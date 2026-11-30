package system_dns

import (
	"reflect"
	"testing"
)

func TestParseScutilDNS(t *testing.T) {
	sample := `DNS configuration

resolver #1
  nameserver[0] : 10.10.102.1
  if_index : 44 (utun4)
  flags    : Supplemental, Request A records, Request AAAA records
  order    : 103600

resolver #2
  nameserver[0] : 2804:868:3:cd17:143:255:225:200
  nameserver[1] : 2804:868:3:cd17:143:255:225:201
  nameserver[2] : 143.255.225.200
  nameserver[3] : 143.255.225.201
  if_index : 18 (en7)
  order    : 200000

resolver #3
  domain   : local
  options  : mdns
  timeout  : 5
  nameserver[0] : 169.254.1.1

resolver #4
  nameserver[0] : 10.255.0.2
  nameserver[1] : 127.0.0.1
  nameserver[2] : 198.18.0.1
  if_index : 30 (utun9)

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 143.255.225.200
  if_index : 18 (en7)

resolver #2
  nameserver[0] : 10.60.0.1
  if_index : 20 (en0)

resolver #3
  nameserver[0] : 10.10.102.1
  if_index : 44 (utun4)
`

	got := parseScutilDNS(sample)
	want := []string{
		"10.10.102.1",
		"10.60.0.1",
		"143.255.225.200",
		"143.255.225.201",
		"2804:868:3:cd17:143:255:225:200",
		"2804:868:3:cd17:143:255:225:201",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseScutilDNS mismatch:\n got: %v\nwant: %v", got, want)
	}
}
