package mitm

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
)

// WSFrameVerdict describes how the RFC 6455 frame engine should handle a
// reassembled WebSocket text message. Future LuxWig policies plug in here.
type WSFrameVerdict struct {
	// Block aborts the frame so it is NOT forwarded.
	Block bool
	// Reason is placed in the 1008 Policy Violation close frame when Block is true
	// and SyntheticReply is empty.
	Reason string
	// SyntheticReply, if non-empty, is sent directly back to the peer while the
	// blocked frame is dropped — keeping the WebSocket session alive.
	SyntheticReply []byte
	// RewrittenPayload, if non-empty, replaces the forwarded frame payload.
	RewrittenPayload []byte
}

// WSFrameHook is an optional callback invoked for each reassembled text message
// on a bumped WebSocket connection. dir is "client" (client -> server) or
// "server" (server -> client). When nil, WebSockets run zero-copy io.Copy.
type WSFrameHook func(url, host, dir string, payload []byte) WSFrameVerdict

const maxWSMessageBuffer = 4 * 1024 * 1024 // 4 MB safety cap per reassembled text frame

// BuildWSFrame constructs a single RFC 6455 WebSocket frame.
// Pass a non-nil maskKey for client -> server frames (RFC 6455 §5.1).
func BuildWSFrame(fin bool, opcode byte, payload []byte, maskKey *[4]byte) []byte {
	var buf bytes.Buffer
	b0 := opcode & 0x0F
	if fin {
		b0 |= 0x80
	}
	buf.WriteByte(b0)

	masked := maskKey != nil
	pLen := len(payload)
	var b1 byte
	if masked {
		b1 = 0x80
	}

	switch {
	case pLen <= 125:
		b1 |= byte(pLen)
		buf.WriteByte(b1)
	case pLen <= 65535:
		b1 |= 126
		buf.WriteByte(b1)
		buf.WriteByte(byte(pLen >> 8))
		buf.WriteByte(byte(pLen & 0xFF))
	default:
		b1 |= 127
		buf.WriteByte(b1)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(pLen))
		buf.Write(ext[:])
	}

	if masked {
		buf.Write(maskKey[:])
		maskedData := make([]byte, pLen)
		for i, b := range payload {
			maskedData[i] = b ^ maskKey[i%4]
		}
		buf.Write(maskedData)
	} else {
		buf.Write(payload)
	}
	return buf.Bytes()
}

// SendWSTextFrame writes an unmasked RFC 6455 Text frame (server -> client).
func SendWSTextFrame(w io.Writer, payload []byte) error {
	_, err := w.Write(BuildWSFrame(true, 0x01, payload, nil))
	return err
}

// SendWSClientMaskedTextFrame writes a masked RFC 6455 Text frame (client -> server).
func SendWSClientMaskedTextFrame(w io.Writer, payload []byte) error {
	var maskKey [4]byte
	if _, err := rand.Read(maskKey[:]); err != nil {
		maskKey = [4]byte{0x12, 0x34, 0x56, 0x78}
	}
	_, err := w.Write(BuildWSFrame(true, 0x01, payload, &maskKey))
	return err
}

// SendWSCloseFrame writes an unmasked RFC 6455 Close control frame (opcode 0x8).
func SendWSCloseFrame(w io.Writer, code uint16, reason string) {
	if len(reason) > 123 {
		reason = reason[:123]
	}
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload[:2], code)
	copy(payload[2:], reason)
	_, _ = w.Write(BuildWSFrame(true, 0x08, payload, nil))
}

// PipeWebSocketFrames reads RFC 6455 frames from src, reassembles fragmented
// text messages, invokes hook, and forwards allowed/rewritten frames to dst.
// When clientToServer is true, rewritten frames are masked per RFC 6455 §5.1
// and synthetic/close responses are written back to peerBackWriter.
func PipeWebSocketFrames(
	dst io.Writer,
	src io.Reader,
	peerBackWriter io.Writer,
	clientToServer bool,
	reqURL, host string,
	hook WSFrameHook,
) error {
	if hook == nil {
		_, err := io.Copy(dst, src)
		return err
	}

	dir := "server"
	if clientToServer {
		dir = "client"
	}

	br := bufio.NewReaderSize(src, 32*1024)
	var fragBuf bytes.Buffer
	var rawFrames [][]byte
	inTextFrag := false

	for {
		var hdr [2]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return err
		}

		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7F)

		var rawFrame bytes.Buffer
		rawFrame.Write(hdr[:])

		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return err
			}
			rawFrame.Write(ext[:])
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return err
			}
			rawFrame.Write(ext[:])
			payloadLen = binary.BigEndian.Uint64(ext[:])
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(br, maskKey[:]); err != nil {
				return err
			}
			rawFrame.Write(maskKey[:])
		}

		// Stream oversized payloads directly without buffering in RAM.
		if payloadLen > maxWSMessageBuffer {
			if _, err := dst.Write(rawFrame.Bytes()); err != nil {
				return err
			}
			if _, err := io.CopyN(dst, br, int64(payloadLen)); err != nil {
				return err
			}
			fragBuf.Reset()
			rawFrames = nil
			inTextFrag = false
			continue
		}

		payload := make([]byte, payloadLen)
		if payloadLen > 0 {
			if _, err := io.ReadFull(br, payload); err != nil {
				return err
			}
			rawFrame.Write(payload)
		}

		// Control frames (0x8 close, 0x9 ping, 0xA pong) can interleave inside
		// fragmented data messages per RFC 6455 §5.4 — forward immediately.
		if opcode >= 0x08 {
			if _, err := dst.Write(rawFrame.Bytes()); err != nil {
				return err
			}
			continue
		}

		// Binary frames pass straight through untouched.
		if opcode == 0x02 && !inTextFrag {
			if _, err := dst.Write(rawFrame.Bytes()); err != nil {
				return err
			}
			continue
		}

		if opcode == 0x01 {
			inTextFrag = true
			fragBuf.Reset()
			rawFrames = nil
		}

		if !inTextFrag {
			if _, err := dst.Write(rawFrame.Bytes()); err != nil {
				return err
			}
			continue
		}

		// Unmask a copy for inspection without mutating rawFrame.
		decoded := payload
		if masked {
			decoded = make([]byte, len(payload))
			for i, b := range payload {
				decoded[i] = b ^ maskKey[i%4]
			}
		}
		fragBuf.Write(decoded)
		rawFrames = append(rawFrames, append([]byte(nil), rawFrame.Bytes()...))

		if !fin {
			continue
		}

		msg := fragBuf.Bytes()
		verdict := hook(reqURL, host, dir, msg)
		if verdict.Block {
			if len(verdict.SyntheticReply) > 0 && peerBackWriter != nil {
				_ = SendWSTextFrame(peerBackWriter, verdict.SyntheticReply)
				fragBuf.Reset()
				rawFrames = nil
				inTextFrag = false
				continue
			}
			if peerBackWriter != nil {
				reason := verdict.Reason
				if reason == "" {
					reason = "Blocked by policy"
				}
				SendWSCloseFrame(peerBackWriter, 1008, reason)
			}
			return io.EOF
		}

		if len(verdict.RewrittenPayload) > 0 {
			var err error
			if clientToServer {
				err = SendWSClientMaskedTextFrame(dst, verdict.RewrittenPayload)
			} else {
				err = SendWSTextFrame(dst, verdict.RewrittenPayload)
			}
			if err != nil {
				return err
			}
		} else {
			for _, rf := range rawFrames {
				if _, err := dst.Write(rf); err != nil {
					return err
				}
			}
		}

		fragBuf.Reset()
		rawFrames = nil
		inTextFrag = false
	}
}
