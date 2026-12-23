//go:build !linux

package tcpdiag

import "errors"

func Dump(proc string, pid int, limit int) ([]Socket, error) {
	return nil, errors.ErrUnsupported
}
