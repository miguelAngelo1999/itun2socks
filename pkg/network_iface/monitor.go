package network_iface

import (
	"context"
	"net"

	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/pkg/clash/component/dialer"
	"github.com/igoogolx/itun2socks/pkg/log"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sirupsen/logrus"
	"go.uber.org/atomic"
)

var defaultInterfaceName = atomic.NewString("")
var defaultInterfaceMonitor tun.DefaultInterfaceMonitor
var networkUpdateMonitor tun.NetworkUpdateMonitor

func GetDefaultInterfaceName() string {
	return defaultInterfaceName.Load()
}

func GetDefaultInterfaceMonitor() tun.DefaultInterfaceMonitor {
	return defaultInterfaceMonitor
}

type ErrorHandler struct {
}

func (e ErrorHandler) NewError(_ context.Context, err error) {
	log.Errorln(log.FormatLog(log.ExecutorPrefix, "network interface monitor: %v"), err)
}

var monitorCallback *list.Element[tun.DefaultInterfaceUpdateCallback]

func StartMonitor() error {
	setting, err := configuration.GetSetting()
	if err != nil {
		return err
	}
	pinned := setting.DefaultInterface
	if len(pinned) != 0 {
		update(pinned)
	}

	// Always create NetworkUpdateMonitor and DefaultInterfaceMonitor — sing-tun
	// requires a non-nil InterfaceMonitor for TUN/mixed mode (NativeTun.Start
	// calls RegisterMyInterface).
	networkUpdateMonitor, err = tun.NewNetworkUpdateMonitor(logrus.StandardLogger())
	if err != nil {
		return E.Cause(err, "create NetworkUpdateMonitor")
	}
	err = networkUpdateMonitor.Start()
	if err != nil {
		return E.Cause(err, "start NetworkUpdateMonitor")
	}

	defaultInterfaceMonitor, err = newPlatformDefaultInterfaceMonitor(
		networkUpdateMonitor,
		logrus.StandardLogger(),
		pinned,
	)
	if err != nil {
		return E.Cause(err, "create DefaultInterfaceMonitor")
	}
	monitorCallback = defaultInterfaceMonitor.RegisterCallback(func(defaultInterface *control.Interface, flags int) {
		// When the user/admin explicitly pinned setting.DefaultInterface, never
		// let OS route churn overwrite it with another adapter (e.g. a virtual
		// loopback NIC).
		if len(pinned) != 0 {
			return
		}
		if defaultInterface != nil {
			update(defaultInterface.Name)
		}
	})
	err = defaultInterfaceMonitor.Start()
	if err != nil {
		return E.Cause(err, "start DefaultInterfaceMonitor")
	}
	if len(pinned) == 0 && defaultInterfaceMonitor.DefaultInterface() != nil {
		update(defaultInterfaceMonitor.DefaultInterface().Name)
	}
	return nil
}

func StopMonitor() error {
	defer func() {
		defaultInterfaceMonitor = nil
		networkUpdateMonitor = nil
		monitorCallback = nil
		defaultInterfaceName.Store("")
		dialer.DefaultInterface.Store("")
	}()
	if monitorCallback != nil {
		defaultInterfaceMonitor.UnregisterCallback(monitorCallback)
	}
	if networkUpdateMonitor != nil {
		err := networkUpdateMonitor.Close()
		if err != nil {
			return err
		}
	}
	if defaultInterfaceMonitor != nil {
		err := defaultInterfaceMonitor.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func update(name string) {
	defaultInterfaceName.Store(name)
	dialer.DefaultInterface.Store(name)
	log.Infoln(log.FormatLog(log.ExecutorPrefix, "update default interface: %v"), name)
}

func getLocalIp() (net.IP, error) {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return nil, err
	}
	defer func(conn net.Conn) {
		err := conn.Close()
		if err != nil {
			log.Debugln(log.FormatLog(log.ExecutorPrefix, "close connection error in getLocalIp:"), err)
		}
	}(conn)

	localAddress := conn.LocalAddr().(*net.UDPAddr)

	return localAddress.IP, nil
}

func GetLanV4Address() string {
	ip, err := getLocalIp()
	if err != nil {
		return ""
	}
	return ip.String()
}
