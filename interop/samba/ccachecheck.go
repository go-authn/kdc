package samba

import (
	"encoding/binary"
	"errors"
)

// maxCCache bounds a credential cache: a real one holds a few tickets (a few
// KiB), so a megabyte is generous and keeps the walk and gokrb5 cheap.
const maxCCache = 1 << 20

// errCCacheShape is what checkCCache returns for a credential cache whose
// lengths or counts do not fit the bytes that hold them.
var errCCacheShape = errors.New("credential cache lengths do not fit its bytes")

// checkCCache walks a credential cache the way gokrb5 v8.4.4 does
// (credentials.CCache.Unmarshal) and refuses one whose lengths or counts exceed
// the bytes left. gokrb5 sizes `make([]HostAddress, n)` and
// `make([]AuthorizationDataEntry, n)` from a 32-bit count read from the file
// before it checks anything: a few dozen bytes naming 2^31 entries ask for
// tens of gigabytes, which is a fatal out-of-memory, not a panic, so the
// recover in TicketTypes cannot turn it into a refusal (found by
// FuzzTicketTypes in the nightly: the fuzz worker died while minimizing).
// Nothing here allocates from a length before it is compared with len(b).
func checkCCache(b []byte) error {
	if len(b) > maxCCache {
		return errCCacheShape
	}
	r := ccReader{b: b}
	if r.u8() != 5 {
		return errCCacheShape
	}
	version := r.u8()
	if version < 1 || version > 4 {
		return errCCacheShape
	}
	var order binary.ByteOrder = binary.BigEndian
	if version == 1 || version == 2 {
		order = binary.NativeEndian
	}
	r.order = order
	if version == 4 {
		hl := int(r.u16())
		// gokrb5 loops while the offset is within the header length, each
		// field being a tag, a length and its value.
		for r.err == nil && r.p <= hl {
			r.u16()
			n := int(r.u16())
			r.skip(n)
		}
	}
	r.principal(version)
	for r.err == nil && r.p < len(b) {
		r.principal(version)
		r.principal(version)
		r.u16() // key type
		if version == 3 {
			r.u16()
		}
		r.data() // key value
		r.skip(16)
		r.skip(1)
		r.skip(4)
		for _, perEntry := range []int{2 + 4, 2 + 4} { // addr type + data length; ad type + data length
			n := r.count(perEntry)
			for i := 0; i < n && r.err == nil; i++ {
				r.u16()
				r.data()
			}
		}
		r.data() // ticket
		r.data() // second ticket
	}
	return r.err
}

type ccReader struct {
	b     []byte
	p     int
	order binary.ByteOrder
	err   error
}

func (r *ccReader) fail() { r.err = errCCacheShape }

func (r *ccReader) skip(n int) {
	if n < 0 || n > len(r.b)-r.p {
		r.fail()
		return
	}
	r.p += n
}

func (r *ccReader) u8() byte {
	if r.err != nil || r.p >= len(r.b) {
		r.fail()
		return 0
	}
	v := r.b[r.p]
	r.p++
	return v
}

func (r *ccReader) u16() uint16 {
	if r.err != nil || len(r.b)-r.p < 2 {
		r.fail()
		return 0
	}
	order := r.order
	if order == nil {
		order = binary.BigEndian
	}
	v := order.Uint16(r.b[r.p:])
	r.p += 2
	return v
}

func (r *ccReader) i32() int32 {
	if r.err != nil || len(r.b)-r.p < 4 {
		r.fail()
		return 0
	}
	v := int32(r.order.Uint32(r.b[r.p:]))
	r.p += 4
	return v
}

// count reads a 32-bit count of entries that each take at least perEntry
// bytes, and refuses one the remaining bytes cannot hold.
func (r *ccReader) count(perEntry int) int {
	n := r.i32() // 0 once r.err is set, which the checks below accept
	if n < 0 || int64(n)*int64(perEntry) > int64(len(r.b)-r.p) {
		r.fail()
		return 0
	}
	return int(n)
}

// data reads a 32-bit length and skips that many bytes.
func (r *ccReader) data() {
	r.skip(int(r.i32())) // i32 is 0 once r.err is set
}

func (r *ccReader) principal(version byte) {
	if version != 1 {
		r.i32() // name type
	}
	nc := int(r.i32())
	if version == 1 {
		nc--
	}
	r.data() // realm
	if r.err == nil && (nc < 0 || nc > (len(r.b)-r.p)/4) {
		r.fail()
		return
	}
	for i := 0; i < nc && r.err == nil; i++ {
		r.data()
	}
}
