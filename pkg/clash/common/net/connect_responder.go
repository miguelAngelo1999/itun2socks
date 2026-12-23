package net

import "net"

// ConnectResponder is optionally implemented by a net.Conn created for an
// HTTP CONNECT request whose response header has not been written yet.
// Callers confirm the upstream dial by calling RespondConnect(nil) (writes
// "200 Connection established") or reject it with RespondConnect(err) (writes
// "502 Bad Gateway"). Implementations must be idempotent and safe for
// concurrent calls.
type ConnectResponder interface {
	RespondConnect(err error) error
}

// RespondConnectIfPending walks conn and any wrapped Upstream() / UnwrapConn()
// layers, calling RespondConnect(dialErr) on the first ConnectResponder found.
// It returns nil when conn has no pending CONNECT response.
func RespondConnectIfPending(conn net.Conn, dialErr error) error {
	for cur := any(conn); cur != nil; {
		if r, ok := cur.(ConnectResponder); ok {
			return r.RespondConnect(dialErr)
		}
		if u, ok := cur.(interface{ Upstream() any }); ok {
			cur = u.Upstream()
			continue
		}
		if u, ok := cur.(interface{ UnwrapConn() net.Conn }); ok {
			cur = u.UnwrapConn()
			continue
		}
		break
	}
	return nil
}
