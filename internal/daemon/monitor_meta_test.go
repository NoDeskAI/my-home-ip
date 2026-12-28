package daemon

import "testing"

func TestKernelMetaTypeClassification(t *testing.T) {
	tunSamples := []string{
		"tun/tun-myhomeip",
		"tun-myhomeip (TUN)",
		"TUN-MyHomeIP2 (TUN)",
	}
	for _, s := range tunSamples {
		if !isKernelTUNMetaType(s) {
			t.Fatalf("expected %q to be recognized as TUN inbound metadata", s)
		}
		if isKernelResInboundMetaType(s) {
			t.Fatalf("did not expect %q to match residential mixed inbound metadata", s)
		}
	}

	resSamples := []string{
		"mixed/in-res-063659acdb80",
		"in-res-063659acdb80 (SOCKS5)",
		"in-res-063659acdb80 (HTTP)",
	}
	for _, s := range resSamples {
		if !isKernelResInboundMetaType(s) {
			t.Fatalf("expected %q to be recognized as internal residential inbound metadata", s)
		}
		if isKernelTUNMetaType(s) {
			t.Fatalf("did not expect %q to match TUN inbound metadata", s)
		}
	}

	nonTUNSamples := []string{
		"mixed/in-clash",
		"in-clash (HTTP)",
		"in-clash (SOCKS5)",
		"",
	}
	for _, s := range nonTUNSamples {
		if isKernelTUNMetaType(s) || isKernelResInboundMetaType(s) {
			t.Fatalf("expected %q to match neither TUN nor residential inbound metadata", s)
		}
	}
}
