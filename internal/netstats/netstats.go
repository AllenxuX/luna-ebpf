// Package netstats reads TCP statistics shared by a network namespace.
package netstats

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const prefix = "luna_netns_tcp_"

type metric struct {
	suffix, help string
}

var sources = []struct {
	file, section string
	fields        map[string]metric
}{
	{"snmp", "Tcp:", map[string]metric{
		"InSegs":       {"in_segs_total", "TCP segments received."},
		"OutSegs":      {"out_segs_total", "TCP segments sent (Tcp OutSegs)."},
		"RetransSegs":  {"retrans_segs_total", "TCP segments retransmitted."},
		"CurrEstab":    {"current_established", "TCP connections in ESTABLISHED or CLOSE_WAIT."},
		"EstabResets":  {"established_resets_total", "TCP resets from ESTABLISHED or CLOSE_WAIT."},
		"OutRsts":      {"out_resets_total", "TCP segments sent with RST set."},
		"ActiveOpens":  {"active_opens_total", "TCP active opens."},
		"PassiveOpens": {"passive_opens_total", "TCP passive opens."},
		"AttemptFails": {"attempt_fails_total", "Failed TCP connection attempts."},
		"InErrs":       {"in_errors_total", "TCP segments received with errors."},
	}},
	{"netstat", "TcpExt:", map[string]metric{
		"TCPDSACKRecv":        {"dsack_recv_total", "Received duplicate SACKs (TCPDSACKRecv)."},
		"TCPDSACKOfoRecv":     {"dsack_ofo_recv_total", "Received duplicate SACKs for out-of-order data."},
		"TCPDSACKOldSent":     {"dsack_old_sent_total", "Duplicate SACKs sent for old data."},
		"TCPDSACKOfoSent":     {"dsack_ofo_sent_total", "Duplicate SACKs sent for out-of-order data."},
		"TCPDSACKRecvSegs":    {"dsack_recv_segs_total", "Segments reported by received duplicate SACKs."},
		"TCPOFOQueue":         {"ofo_queue_total", "Packets queued out of order."},
		"TCPOFODrop":          {"ofo_drop_total", "Out-of-order packet drops."},
		"TCPOFOMerge":         {"ofo_merge_total", "Out-of-order queue merges."},
		"TCPTimeouts":         {"timeouts_total", "TCP retransmission timeouts."},
		"TCPFastRetrans":      {"fast_retrans_total", "Fast TCP retransmissions."},
		"TCPSlowStartRetrans": {"slow_start_retrans_total", "Slow start TCP retransmissions."},
		"TCPSpuriousRTOs":     {"spurious_rtos_total", "Spurious TCP retransmission timeouts."},
		"TCPLostRetransmit":   {"lost_retransmit_total", "TCP retransmissions marked lost."},
		"TCPSynRetrans":       {"syn_retrans_total", "TCP SYN retransmissions."},
		"TCPRetransFail":      {"retrans_fail_total", "Failed TCP retransmissions."},
		"ListenOverflows":     {"listen_overflows_total", "TCP listen queue overflows."},
		"ListenDrops":         {"listen_drops_total", "TCP listener drops."},
		"TCPBacklogDrop":      {"backlog_drops_total", "TCP backlog drops."},
		"TCPRcvQDrop":         {"receive_queue_drops_total", "TCP receive queue drops."},
	}},
	// orphan, alloc and mem in sockstat are global across namespaces.
	{"sockstat", "TCP:", map[string]metric{
		"inuse": {"inuse", "IPv4 TCP sockets in use."},
		"tw":    {"time_wait", "TCP TIME_WAIT sockets."},
	}},
}

// Help describes all possible metrics. Fields unavailable on a kernel are absent from Read.
var Help = func() map[string]string {
	h := make(map[string]string)
	for _, s := range sources {
		for _, f := range s.fields {
			h[prefix+f.suffix] = f.help
		}
	}
	return h
}()

// Read returns successful sources along with any per-file errors. The caller
// must deduplicate by network namespace, including containers using host networking.
func Read(proc string, pid int) (map[string]float64, error) {
	if pid <= 0 || proc == "" {
		return nil, errors.New("expected a proc root and positive PID")
	}
	out := make(map[string]float64)
	var errs []error
	for _, s := range sources {
		path := filepath.Join(proc, strconv.Itoa(pid), "net", s.file)
		data, err := os.ReadFile(path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		values, err := parse(string(data), s.section, s.fields)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		for k, v := range values {
			out[k] = v
		}
	}
	return out, errors.Join(errs...)
}

func parse(data, section string, fields map[string]metric) (map[string]float64, error) {
	lines := strings.Split(data, "\n")
	for i, line := range lines {
		row := strings.Fields(line)
		if len(row) == 0 || row[0] != section {
			continue
		}
		var keys, values []string
		if section == "TCP:" {
			if len(row)%2 != 1 {
				return nil, errors.New("incomplete sockstat pair")
			}
			for j := 1; j < len(row); j += 2 {
				keys = append(keys, row[j])
				values = append(values, row[j+1])
			}
		} else {
			if i+1 >= len(lines) {
				return nil, errors.New("missing values")
			}
			next := strings.Fields(lines[i+1])
			if len(next) != len(row) || next[0] != section {
				return nil, errors.New("mismatched header and values")
			}
			keys, values = row[1:], next[1:]
		}
		out := make(map[string]float64)
		for j, key := range keys {
			f, ok := fields[key]
			if !ok {
				continue
			}
			value, err := strconv.ParseUint(values[j], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			name := prefix + f.suffix
			if _, ok := out[name]; ok {
				return nil, fmt.Errorf("duplicate field %s", key)
			}
			out[name] = float64(value)
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("no supported %s fields", section)
		}
		return out, nil
	}
	return nil, fmt.Errorf("missing %s section", section)
}
