//go:build ignore

// TCP sender fixture for test-peers.py. One independent writer per client.
package main

import (
	"fmt"
	"io"
	"net"
	"time"
)

func main() {
	l, err := net.Listen("tcp4", ":9092")
	if err != nil {
		panic(err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			panic(err)
		}
		go func() {
			defer c.Close()
			c.(*net.TCPConn).SetWriteBuffer(256 * 1024)
			var start [1]byte
			if _, err := io.ReadFull(c, start[:]); err != nil {
				return
			}
			fmt.Println(c.RemoteAddr())
			data := make([]byte, 4096)
			for {
				if _, err := c.Write(data); err != nil {
					return
				}
				time.Sleep(3 * time.Millisecond)
			}
		}()
	}
}
