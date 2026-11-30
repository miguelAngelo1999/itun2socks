package dialer

import (
	"net"
	"testing"
)

func TestIsPrivateKernelRouteIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"10.10.102.49", true},
		{"192.168.1.1", true},
		{"172.16.0.1", true},
		{"127.0.0.1", true},
		{"10.255.0.1", false},
		{"10.255.0.2", false},
		{"198.18.0.1", false},
		{"1.1.1.1", false},
		{"189.56.103.158", false},
	}

	for _, tc := range cases {
		ip := net.ParseIP(tc.ip)
		if got := isPrivateKernelRouteIP(ip); got != tc.want {
			t.Errorf("isPrivateKernelRouteIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if isPrivateKernelRouteIP(nil) {
		t.Errorf("isPrivateKernelRouteIP(nil) = true, want false")
	}
}
