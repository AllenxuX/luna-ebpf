package tcpdiag

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Dump returns at most limit TCP sockets from pid's network namespace.
func Dump(proc string, pid int, limit int) ([]Socket, error) {
	if pid <= 0 || limit <= 0 {
		return nil, errors.New("tcpdiag: pid and limit must be positive")
	}
	fd, err := openDiag(filepath.Join(proc, strconv.Itoa(pid), "ns", "net"))
	if err != nil {
		return nil, fmt.Errorf("tcpdiag pid %d: %w", pid, err)
	}
	defer unix.Close(fd)
	timeout := unix.Timeval{Sec: 1}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		return nil, err
	}
	buf := make([]byte, 64<<10)
	var out []Socket
	deadline := time.Now().Add(2 * time.Second)
	for _, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		err := dumpFamily(fd, family, buf, deadline, limit, &out)
		if family == unix.AF_INET6 && errors.Is(err, unix.EAFNOSUPPORT) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tcpdiag family %d: %w", family, err)
		}
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// Only socket creation needs setns. A dedicated goroutine lets the runtime
// retire the locked thread if restoring its original namespace fails.
func openDiag(path string) (fd int, err error) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		restoreOK := true
		defer func() {
			if restoreOK {
				runtime.UnlockOSThread()
			}
		}()
		self, e := os.Open("/proc/thread-self/ns/net")
		if e != nil {
			err = e
			return
		}
		defer self.Close()
		target, e := os.Open(path)
		if e != nil {
			err = e
			return
		}
		defer target.Close()
		a, e := self.Stat()
		if e != nil {
			err = e
			return
		}
		b, e := target.Stat()
		if e != nil {
			err = e
			return
		}
		if !os.SameFile(a, b) {
			if err = unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
				return
			}
			restoreOK = false
			defer func() {
				if e := unix.Setns(int(self.Fd()), unix.CLONE_NEWNET); e != nil {
					if err == nil {
						unix.Close(fd)
					}
					fd, err = -1, fmt.Errorf("restore netns: %w", e)
					return
				}
				restoreOK = true
			}()
		}
		fd, err = unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	}()
	<-done
	return fd, err
}

func dumpFamily(fd int, family byte, buf []byte, deadline time.Time, limit int, out *[]Socket) error {
	// nlmsghdr + inet_diag_req_v2. CGROUP_ID is a response-only attribute
	// automatically emitted when CONFIG_SOCK_CGROUP_DATA is available.
	var req [unix.NLMSG_HDRLEN + 56]byte
	native.PutUint32(req[:], uint32(len(req)))
	native.PutUint16(req[4:], unix.SOCK_DIAG_BY_FAMILY)
	native.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	native.PutUint32(req[8:], uint32(family))
	req[16], req[17] = family, unix.IPPROTO_TCP
	req[18] = 1<<(diagInfo-1) | 1<<(diagCong-1)
	native.PutUint32(req[20:], ^uint32(0))
	if err := unix.Sendto(fd, req[:], unix.MSG_DONTWAIT, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	for {
		if time.Now().After(deadline) {
			return os.ErrDeadlineExceeded
		}
		n, _, flags, from, err := unix.Recvmsg(fd, buf, nil, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if src, ok := from.(*unix.SockaddrNetlink); !ok || src.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
			return errors.New("invalid or truncated netlink response")
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m.Header.Seq != uint32(family) || m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return errors.New("unexpected or interrupted netlink dump")
			}
			switch m.Header.Type {
			case unix.NLMSG_DONE, unix.NLMSG_ERROR:
				if len(m.Data) >= 4 {
					if code := int32(native.Uint32(m.Data)); code != 0 {
						return unix.Errno(-code)
					}
				} else if m.Header.Type == unix.NLMSG_ERROR {
					return errors.New("short netlink error")
				}
				if m.Header.Type == unix.NLMSG_DONE {
					return nil
				}
			case unix.SOCK_DIAG_BY_FAMILY:
				s, err := decode(m.Data)
				if err != nil {
					return err
				}
				*out = append(*out, s)
				if len(*out) >= limit {
					return nil
				}
			default:
				return fmt.Errorf("unexpected netlink message %d", m.Header.Type)
			}
		}
	}
}
