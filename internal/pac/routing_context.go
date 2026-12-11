package pac

import "context"

// routingContextKey is the private key type for request-scoped routing hints
// passed from the connection layer (conn/tcp.go) down into PAC-only outbounds
// (outbound.PacDynamic) without widening the generic dialer interface or the
// shared C.Metadata struct.
type routingContextKey struct{ name string }

var explicitUserProxyKey = routingContextKey{name: "explicitUserProxy"}

// WithExplicitUserProxy marks ctx as carrying an explicit user PROXY/named-proxy
// rule from the Rules page. A PAC-only outbound uses this to honor the user's
// intent: it must route through a PAC-selected upstream and never silently go
// DIRECT just because the PAC returned DIRECT for this destination. Explicit
// user rules always win over a proxy's PAC verdict.
func WithExplicitUserProxy(ctx context.Context) context.Context {
	return context.WithValue(ctx, explicitUserProxyKey, true)
}

// IsExplicitUserProxy reports whether ctx was marked by WithExplicitUserProxy.
func IsExplicitUserProxy(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(explicitUserProxyKey).(bool)
	return v
}
