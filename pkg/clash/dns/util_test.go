package dns

import (
	"context"
	"net"
	"testing"
	"time"

	D "github.com/miekg/dns"
)

type stubDNSClient struct {
	delay time.Duration
	resp  *D.Msg
	err   error
}

func (s *stubDNSClient) Exchange(m *D.Msg) (*D.Msg, error) {
	return s.ExchangeContext(context.Background(), m)
}

func (s *stubDNSClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if s.err != nil {
		return nil, s.err
	}
	return s.resp, nil
}

func (s *stubDNSClient) GetServers() []string {
	return []string{"stub"}
}

func newQuestionMsg(name string, qtype uint16) *D.Msg {
	m := new(D.Msg)
	m.SetQuestion(D.Fqdn(name), qtype)
	return m
}

func TestBatchExchangePrefersAnswerOverFastNODATA(t *testing.T) {
	q := newQuestionMsg("planos-saude-grupo.duckdns.org", D.TypeA)

	nodata := handleMsgWithEmptyAnswer(q)

	withAnswer := new(D.Msg)
	withAnswer.SetReply(q)
	withAnswer.Answer = []D.RR{
		&D.A{
			Hdr: D.RR_Header{
				Name:   D.Fqdn("planos-saude-grupo.duckdns.org"),
				Rrtype: D.TypeA,
				Class:  D.ClassINET,
				Ttl:    60,
			},
			A: net.ParseIP("10.10.102.49").To4(),
		},
	}

	clients := []dnsClient{
		&stubDNSClient{delay: 1 * time.Millisecond, resp: nodata},
		&stubDNSClient{delay: 25 * time.Millisecond, resp: withAnswer},
	}

	got, err := batchExchange(context.Background(), clients, q)
	if err != nil {
		t.Fatalf("batchExchange returned unexpected error: %v", err)
	}
	if len(got.Answer) != 1 {
		t.Fatalf("expected 1 answer record, got %d", len(got.Answer))
	}
	if ips := msgToIP(got); len(ips) != 1 || ips[0].String() != "10.10.102.49" {
		t.Fatalf("expected 10.10.102.49, got %v", ips)
	}
}

func TestBatchExchangeFallsBackToEmptyAnswerWhenAllNODATA(t *testing.T) {
	q := newQuestionMsg("no-record.example.org", D.TypeA)
	nodata := handleMsgWithEmptyAnswer(q)

	clients := []dnsClient{
		&stubDNSClient{resp: nodata},
		&stubDNSClient{resp: nodata},
	}

	got, err := batchExchange(context.Background(), clients, q)
	if err != nil {
		t.Fatalf("batchExchange returned unexpected error: %v", err)
	}
	if got.Rcode != D.RcodeSuccess || len(got.Answer) != 0 {
		t.Fatalf("expected empty NOERROR fallback, got rcode=%d answers=%d", got.Rcode, len(got.Answer))
	}
}
