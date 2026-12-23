package netstats

import (
	"maps"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "42", "net")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for file, data := range files {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestNamespace(t *testing.T) {
	root := fixture(t, map[string]string{
		"snmp":     "Ip: InReceives\nIp: 12\nTcp: MaxConn RetransSegs InSegs OutSegs CurrEstab\nTcp: -1 8 0 4294967297 2\n",
		"netstat":  "TcpExt: TCPTimeouts TCPNew TCPDSACKRecv TCPDSACKOfoRecv TCPOFOQueue TCPLostRetransmit\nTcpExt: 3 123 4 5 6 7\n",
		"sockstat": "sockets: used 999\nTCP: orphan 9 tw 10 alloc 11 inuse 12 mem 13\n",
	})
	got, err := Read(root, 42)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{
		prefix + "in_segs_total": 0, prefix + "out_segs_total": 4294967297, prefix + "retrans_segs_total": 8,
		prefix + "current_established": 2, prefix + "timeouts_total": 3, prefix + "dsack_recv_total": 4,
		prefix + "dsack_ofo_recv_total": 5, prefix + "ofo_queue_total": 6, prefix + "lost_retransmit_total": 7,
		prefix + "time_wait": 10, prefix + "inuse": 12,
	}
	if !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for name := range got {
		if Help[name] == "" {
			t.Errorf("missing help for %s", name)
		}
	}
}

func TestPartialRead(t *testing.T) {
	for _, bad := range []string{"", "Tcp: InSegs", "Tcp: InSegs OutSegs\nTcp: 1", "Tcp: InSegs\nUdp: 2", "Tcp: InSegs InSegs\nTcp: 1 2", "Tcp: InSegs OutSegs\nTcp: 1 -1"} {
		root := fixture(t, map[string]string{"snmp": bad, "netstat": "TcpExt: TCPTimeouts\nTcpExt: 0\n"})
		got, err := Read(root, 42)
		if err == nil || !maps.Equal(got, map[string]float64{prefix + "timeouts_total": 0}) {
			t.Errorf("input %q returned %v, %v", bad, got, err)
		}
	}
}

func TestMalformedSockstat(t *testing.T) {
	root := fixture(t, map[string]string{"sockstat": "TCP: inuse 4 tw\n"})
	if got, err := Read(root, 42); err == nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}
