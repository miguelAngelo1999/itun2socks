package executor

import (
	"fmt"
)

type MixedProxyDetail struct {
	HubAddress string `json:"hubAddress"`
}

type MixedProxyClient struct {
	sysClient *SystemProxyClient
	tunClient *TunClient
}

func (m *MixedProxyClient) RuntimeDetail(hubAddress string) (any, error) {
	return m.tunClient.RuntimeDetail(hubAddress)
}

type startCloser interface {
	Start() error
	Close() error
}

func startMixedComponents(sys, tun startCloser) error {
	if sys == nil || tun == nil {
		return fmt.Errorf("mixed proxy components must not be nil (sys=%v, tun=%v)", sys != nil, tun != nil)
	}
	if err := sys.Start(); err != nil {
		return err
	}
	if err := tun.Start(); err != nil {
		_ = sys.Close()
		return err
	}
	return nil
}

func (m *MixedProxyClient) Start() error {
	return startMixedComponents(m.sysClient, m.tunClient)
}

func (m *MixedProxyClient) Close() error {
	sysErr := m.sysClient.Close()
	tunErr := m.tunClient.Close()

	if sysErr != nil && tunErr != nil {
		return fmt.Errorf("%v, %v", sysErr, tunErr)
	}
	if sysErr != nil {
		return sysErr
	}
	if tunErr != nil {
		return tunErr
	}

	return nil
}
