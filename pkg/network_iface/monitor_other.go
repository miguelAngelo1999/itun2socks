//go:build !windows

package network_iface

import (
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

func newPlatformDefaultInterfaceMonitor(
	networkMonitor tun.NetworkUpdateMonitor,
	log logger.Logger,
	_ string,
) (tun.DefaultInterfaceMonitor, error) {
	return tun.NewDefaultInterfaceMonitor(
		networkMonitor,
		log,
		tun.DefaultInterfaceMonitorOptions{
			OverrideAndroidVPN: true,
			InterfaceFinder:    control.NewDefaultInterfaceFinder(),
		},
	)
}
