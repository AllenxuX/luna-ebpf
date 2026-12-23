//go:build !linux

package bpf

import "errors"

type Events struct{}

func (*Events) NeedsInodes() bool { return false }

func NewSelectedEvents(uint32, bool, bool, bool, bool) (*Events, error) { return nil, errEvents }

var errEvents = errors.New("kernel events require Linux")

func NewEvents(uint32, ...bool) (*Events, error)            { return nil, errEvents }
func (*Events) Close() error                                { return nil }
func (*Events) SetOwners(map[uint64]uint64, []uint64) error { return errEvents }
func (*Events) Available() map[string]bool                  { return nil }
func (*Events) Unavailable() map[string]string              { return nil }
func (*Events) Lost() (uint64, error)                       { return 0, errEvents }
func (*Events) Drain() ([]Event, error)                     { return nil, errEvents }
