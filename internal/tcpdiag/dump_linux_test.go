package tcpdiag

import (
	"net"
	"os"
	"testing"
)

func TestDumpLocalListener(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	local := ln.Addr().(*net.TCPAddr).AddrPort()
	sockets, err := Dump("/proc", os.Getpid(), 65536)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sockets {
		if s.Local == local && s.State == "LISTEN" && s.Inode != 0 {
			limited, err := Dump("/proc", os.Getpid(), 1)
			if err != nil || len(limited) != 1 {
				t.Fatalf("limited dump returned %d sockets, %v", len(limited), err)
			}
			return
		}
	}
	t.Fatalf("missing listener %s", local)
}
