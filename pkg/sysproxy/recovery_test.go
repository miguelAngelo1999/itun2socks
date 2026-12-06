package sysproxy

import "testing"

func TestIsLoopbackProxyValue(t *testing.T) {
	cases := []struct {
		val  string
		want bool
	}{
		{"", false},
		{"   ", false},
		{"127.0.0.1:1090", true},
		{"http=127.0.0.1:1090;https=127.0.0.1:1090", true},
		{"socks=127.0.0.1:1090", true},
		{"LocalHost:8080", true},
		{"http://localhost:1090", true},
		{"Current WinHTTP proxy settings:\n\n    Proxy Server(s) :  127.0.0.1:1090\n", true},
		{"Current WinHTTP proxy settings:\n\n    Direct access (no proxy server).\n", false},
		{"proxy.corp.example:8080", false},
		{"10.0.0.5:3128", false},
	}

	for _, tc := range cases {
		if got := isLoopbackProxyValue(tc.val); got != tc.want {
			t.Errorf("isLoopbackProxyValue(%q) = %v, want %v", tc.val, got, tc.want)
		}
	}
}

func TestContainsHijackedDNS(t *testing.T) {
	cases := []struct {
		output string
		target string
		want   bool
	}{
		{"There aren't any DNS Servers set on Wi-Fi.\n", "10.255.0.2", false},
		{"10.255.0.2\n", "10.255.0.2", true},
		{"8.8.8.8\n  10.255.0.2  \n1.1.1.1\n", "10.255.0.2", true},
		{"10.255.0.20\n", "10.255.0.2", false},
		{"192.168.1.1\n", "10.255.0.2", false},
		{"10.255.0.2\n", "", false},
	}

	for _, tc := range cases {
		if got := containsHijackedDNS(tc.output, tc.target); got != tc.want {
			t.Errorf("containsHijackedDNS(%q, %q) = %v, want %v", tc.output, tc.target, got, tc.want)
		}
	}
}
