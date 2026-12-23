package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"time"
)

type Quality struct {
	PeerIP     bool                      `yaml:"peer_ip"`
	MaxPeers   int                       `yaml:"max_peers"`
	PeerTTL    time.Duration             `yaml:"peer_ttl"`
	Enabled    bool                      `yaml:"enabled"`
	Netns      bool                      `yaml:"netns"`
	Info       bool                      `yaml:"info"`
	Events     bool                      `yaml:"events"`
	State      bool                      `yaml:"state"`
	Drops      bool                      `yaml:"drops"`
	Interval   time.Duration             `yaml:"interval"`
	MaxSockets int                       `yaml:"max_sockets"`
	MaxGroups  int                       `yaml:"max_groups"`
	Ports      []uint16                  `yaml:"ports"`
	Containers []string                  `yaml:"containers"`
	PeerGroups map[string][]netip.Prefix `yaml:"peer_groups"`
}

func defaultQuality() Quality {
	return Quality{MaxPeers: 128, PeerTTL: 10 * time.Minute, Interval: 15 * time.Second, MaxSockets: 65536, MaxGroups: 2048, Info: true, Netns: true}
}
func (q Quality) Validate() error {
	if q.Interval < time.Second || q.MaxSockets < 1 || q.MaxSockets > 1048576 || q.MaxGroups < 1 || q.MaxGroups > 65536 {
		return fmt.Errorf("tcp_quality requires interval >=1s, max_sockets 1..1048576 and max_groups 1..65536")
	}
	if q.PeerIP && (q.MaxPeers < 1 || q.MaxPeers > 8192 || q.PeerTTL < 2*q.Interval || q.PeerTTL <= 0) {
		return fmt.Errorf("peer_ip requires max_peers 1..8192 and peer_ttl >= twice interval")
	}
	if len(q.Ports) > 128 || len(q.PeerGroups) > 128 {
		return fmt.Errorf("tcp_quality supports at most 128 ports and 128 peer groups")
	}
	for _, p := range q.Ports {
		if p == 0 {
			return fmt.Errorf("invalid service port 0")
		}
	}
	seen := map[netip.Prefix]bool{}
	valid := regexp.MustCompile("^[a-zA-Z0-9_.-]{1,64}$")
	for name, networks := range q.PeerGroups {
		if name == "other" || !valid.MatchString(name) || len(networks) == 0 {
			return fmt.Errorf("invalid or reserved peer group %q", name)
		}
		for _, n := range networks {
			n = n.Masked()
			if !n.IsValid() || n.Addr().Is4In6() || seen[n] || len(seen) >= 512 {
				return fmt.Errorf("invalid, duplicate or excessive peer CIDR %s", n)
			}
			seen[n] = true
		}
	}
	return nil
}
func (q Quality) Group(addr netip.Addr) string {
	addr = addr.Unmap()
	group, best := "other", -1
	for name, networks := range q.PeerGroups {
		for _, n := range networks {
			if n.Bits() > best && n.Contains(addr) {
				best = n.Bits()
				group = name
			}
		}
	}
	return group
}
