//go:build !windows && !darwin

package routes

import (
	"context"

	"github.com/igoogolx/itun2socks/pkg/sysproxy"
)

func flushOSDNSCachePlatform(_ context.Context) []sysproxy.RecoveryStep {
	return []sysproxy.RecoveryStep{{
		Name:   "OS DNS cache",
		OK:     true,
		Detail: "Not applicable on this platform",
	}}
}
