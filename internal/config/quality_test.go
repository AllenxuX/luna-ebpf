package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestQualityConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	for _, v := range []string{"interval: -1s", "ports: [0]", "peer_groups: {a: [bogus]}", "peer_groups: {a: [10.0.0.0/8], b: [10.0.0.0/8]}", "max_sockets: 0", "peer_ip: true, max_peers: 0", "peer_ip: true, peer_ttl: 1s"} {
		os.WriteFile(p, []byte("tcp_quality: {enabled: true, "+v+"}"), 0600)
		if _, err := Parse([]string{"--config", p}); err == nil {
			t.Fatal(v)
		}
	}
	os.WriteFile(p, []byte("tcp_quality: {enabled: true, ports: [9092], peer_groups: {wide: [10.0.0.0/8], narrow: [10.2.0.0/16]}}"), 0600)
	c, err := Parse([]string{"--config", p})
	if err != nil {
		t.Fatal(err)
	}
	if Default().Quality.Enabled || c.Quality.Group(netip.MustParseAddr("10.2.1.1")) != "narrow" || c.Quality.Group(netip.MustParseAddr("::1")) != "other" {
		t.Fatal(c)
	}
}
