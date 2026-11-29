package dialer

import "go.uber.org/atomic"

var (
	DefaultOptions     []Option
	DefaultInterface   = atomic.NewString("")
	DefaultRoutingMark = atomic.NewInt32(0)
)

type option struct {
	interfaceName      string
	fallbackBind       bool
	addrReuse          bool
	routingMark        int
	multiIfaceFallback bool
}

type Option func(opt *option)

func WithInterface(name string) Option {
	return func(opt *option) {
		opt.interfaceName = name
	}
}

// WithMultiIfaceFallback enables Happy-Eyeballs multi-interface fallback when
// interfaceName is empty (unbound). Useful for reaching upstream proxies that
// are only reachable via a secondary interface (e.g., Wi-Fi LAN while Ethernet
// holds the primary default route).
func WithMultiIfaceFallback(enable bool) Option {
	return func(opt *option) {
		opt.multiIfaceFallback = enable
	}
}

func WithFallbackBind(fallback bool) Option {
	return func(opt *option) {
		opt.fallbackBind = fallback
	}
}

func WithAddrReuse(reuse bool) Option {
	return func(opt *option) {
		opt.addrReuse = reuse
	}
}

func WithRoutingMark(mark int) Option {
	return func(opt *option) {
		opt.routingMark = mark
	}
}
