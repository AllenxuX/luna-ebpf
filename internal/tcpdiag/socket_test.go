package tcpdiag

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func addAttr(b []byte, typ uint16, value []byte) []byte {
	n := 4 + len(value)
	a := make([]byte, (n+3)&^3)
	native.PutUint16(a, uint16(n))
	native.PutUint16(a[2:], typ)
	copy(a[4:], value)
	return append(b, a...)
}

func TestDecode(t *testing.T) {
	b := make([]byte, 72)
	b[0], b[1] = 2, 1
	binary.BigEndian.PutUint16(b[4:], 443)
	binary.BigEndian.PutUint16(b[6:], 23456)
	copy(b[8:], []byte{192, 0, 2, 1})
	copy(b[24:], []byte{192, 0, 2, 2})
	native.PutUint32(b[44:], 7)
	native.PutUint32(b[48:], 2)
	native.PutUint32(b[68:], 123)
	info := make([]byte, 232)
	for offset, value := range map[int]uint32{228: 5000, 144: 100, 8: 200000, 68: 1250, 72: 200, 80: 20, 100: 8, 136: 500} {
		native.PutUint32(info[offset:], value)
	}
	for offset, value := range map[int]uint64{168: 500, 176: 250, 104: 100000, 160: 200000, 200: 1 << 40, 208: 4000} {
		native.PutUint64(info[offset:], value)
	}
	b = addAttr(b, 2, info)
	b = addAttr(b, 4, []byte("cubic\x00"))
	b = addAttr(b, 14, nil)
	b = addAttr(b, 21, native.AppendUint64(nil, 1<<38))
	want := Socket{Local: netip.MustParseAddrPort("192.0.2.1:443"), Remote: netip.MustParseAddrPort("192.0.2.2:23456"),
		State: "ESTABLISHED", Cookie: 2<<32 | 7, Inode: 123, CgroupID: 1 << 38, Algorithm: "cubic",
		RTO: 0.2, RTT: 0.00125, RTTVar: 0.0002, Cwnd: 20, Retrans: 8, SegsOut: 500,
		SendWindow: 5000, NotSent: 100, HasWindow: true, HasBusy: true, BusyUS: 500, RwndLimitedUS: 250, PacingRate: 100000, DeliveryRate: 200000, BytesSent: 1 << 40, BytesRetrans: 4000, HasSegments: true, HasBytes: true}
	if got, err := decode(b); err != nil || got != want {
		t.Fatalf("decode = %+v, %v, want %+v", got, err, want)
	}
}

func TestIPv6AndShortInfo(t *testing.T) {
	b := make([]byte, 72)
	b[0], b[1], b[23] = 10, 10, 1
	for n := 0; n <= 240; n++ {
		info := make([]byte, n)
		if n >= 112 {
			native.PutUint64(info[104:], ^uint64(0))
		}
		got, err := decode(addAttr(b, 2, info))
		if err != nil || got.Local.String() != "[::1]:0" || got.State != "LISTEN" || got.HasBytes != (n >= 216) || got.HasSegments != (n >= 140) || got.HasWindow != (n >= 232) || got.HasBusy != (n >= 184) || got.PacingRate != 0 {
			t.Fatalf("size %d: %+v, %v", n, got, err)
		}
	}
}

func TestMalformed(t *testing.T) {
	b := make([]byte, 72)
	b[0] = 2
	for _, data := range [][]byte{b[:71], make([]byte, 72), append(b, 1), append(b, 0, 0, 0, 0), append(b, 8, 0, 0, 0)} {
		if _, err := decode(data); err == nil {
			t.Fatal("accepted malformed response")
		}
	}
}
