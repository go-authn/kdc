// SPDX-License-Identifier: BSD-3-Clause

package samba

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/keytab"
)

// bombCCache is a version 4 credential cache with one credential whose address
// count is n: a few dozen bytes asking gokrb5 to allocate n entries.
func bombCCache(addrCount, adCount uint32) []byte {
	b := []byte{5, 4, 0, 0} // version 4, empty header
	zero := func(n int) { b = append(b, make([]byte, n)...) }
	u32 := func(v uint32) { b = binary.BigEndian.AppendUint32(b, v) }
	zero(12) // default principal: name type, no components, empty realm
	zero(12) // client
	zero(12) // server
	zero(2)  // key type
	zero(4)  // key value length
	zero(16) // four timestamps
	zero(1)  // is_skey
	zero(4)  // ticket flags
	u32(addrCount)
	if addrCount == 0 {
		u32(adCount)
	}
	return b
}

// The nightly fuzz run of FuzzTicketTypes lost its worker in under a second:
// gokrb5 allocates from a count in the file before checking it, which is a
// fatal out-of-memory that recover cannot catch. TicketTypes must refuse these
// without allocating anything near that size.
func TestTicketTypesRefusesACountTheBytesCannotHold(t *testing.T) {
	for name, cc := range map[string][]byte{
		"addresses":                      bombCCache(0x7fffffff, 0),
		"authorization data":             bombCCache(0, 0x7fffffff),
		"a few more than the bytes hold": bombCCache(1000, 0),
	} {
		var allocs float64
		_, _, err := TicketTypes(cc, keytab.New(), "cifs/"+Host)
		if err == nil || !strings.Contains(err.Error(), "ccache:") {
			t.Errorf("%s: error %v, want a ccache refusal", name, err)
		}
		allocs = testing.AllocsPerRun(5, func() { _, _, _ = TicketTypes(cc, keytab.New(), "cifs/"+Host) })
		if allocs > 50 {
			t.Errorf("%s: %v allocations for a refusal", name, allocs)
		}
	}
}

// A cache the walk accepts but gokrb5 refuses (a header field whose tag is the
// one for the time offset, with a length other than 8) is reported as gokrb5's
// refusal, not as "no service ticket".
func TestTicketTypesReportsTheDecoderRefusal(t *testing.T) {
	cc := []byte{5, 4, 0, 8, 0, 1, 0, 4, 0, 0, 0, 0}
	cc = append(cc, make([]byte, 12)...) // default principal
	if err := checkCCache(cc); err != nil {
		t.Fatalf("the walk refused it: %v", err)
	}
	_, _, err := TicketTypes(cc, keytab.New(), "cifs/"+Host)
	if err == nil || !strings.Contains(err.Error(), "Invalid credential cache header") {
		t.Errorf("error %v, want the decoder's header refusal", err)
	}
}

// ccBuilder writes a credential cache field by field, big-endian (versions 3
// and 4), so a test can break exactly one length or count.
type ccBuilder struct{ b []byte }

func (c *ccBuilder) raw(p ...byte) *ccBuilder { c.b = append(c.b, p...); return c }
func (c *ccBuilder) u16(v uint16) *ccBuilder  { c.b = binary.BigEndian.AppendUint16(c.b, v); return c }
func (c *ccBuilder) u32(v uint32) *ccBuilder  { c.b = binary.BigEndian.AppendUint32(c.b, v); return c }
func (c *ccBuilder) zero(n int) *ccBuilder    { c.b = append(c.b, make([]byte, n)...); return c }

// principal writes a principal with the given component lengths and realm length;
// the bytes follow only when body is true.
func (c *ccBuilder) principal(nc, realm uint32, comps []uint32, body bool) *ccBuilder {
	c.u32(1).u32(nc).u32(realm)
	if body {
		c.zero(int(realm))
	}
	for _, l := range comps {
		c.u32(l)
		if body {
			c.zero(int(l))
		}
	}
	return c
}

func goodCCache(version byte, addrs, ads int, ticket int) []byte {
	c := &ccBuilder{}
	c.raw(5, version)
	if version == 4 {
		c.u16(0)
	}
	c.principal(1, 2, []uint32{3}, true) // default principal
	c.principal(1, 2, []uint32{3}, true) // client
	c.principal(1, 2, []uint32{3}, true) // server
	c.u16(18)
	if version == 3 {
		c.u16(18)
	}
	c.u32(2).zero(2) // key
	c.zero(16).raw(0).zero(4)
	c.u32(uint32(addrs))
	for i := 0; i < addrs; i++ {
		c.u16(2).u32(1).zero(1)
	}
	c.u32(uint32(ads))
	for i := 0; i < ads; i++ {
		c.u16(1).u32(1).zero(1)
	}
	c.u32(uint32(ticket)).zero(ticket) // ticket
	c.u32(0)                           // second ticket
	return c.b
}

func TestCheckCCacheByField(t *testing.T) {
	for _, tc := range []struct {
		name string
		b    []byte
		ok   bool
	}{
		{"v4 with entries", goodCCache(4, 2, 2, 5), true},
		{"v3 with entries", goodCCache(3, 1, 1, 0), true},
		{"empty", nil, false},
		{"first byte 4", append([]byte{4, 4, 0, 0}, goodCCache(4, 0, 0, 0)[4:]...), false},
		// The rest of each is the body of a version 4 cache without its header,
		// which a walk that took the version on trust would read to the end.
		{"version 0", append([]byte{5, 0}, goodCCache(4, 0, 0, 0)[4:]...), false},
		{"version 5", append([]byte{5, 5}, goodCCache(4, 0, 0, 0)[4:]...), false},
		{"only the magic byte", []byte{5}, false},
		{"realm longer than the bytes", (&ccBuilder{}).raw(5, 4).u16(0).principal(0, 1<<30, nil, false).b, false},
		{"negative realm", (&ccBuilder{}).raw(5, 4).u16(0).principal(0, 1<<31, nil, false).b, false},
		{"huge component count", (&ccBuilder{}).raw(5, 4).u16(0).principal(1<<30, 0, nil, false).b, false},
		{"negative component count", (&ccBuilder{}).raw(5, 4).u16(0).principal(1<<31, 0, nil, false).b, false},
		{"header field past the end", []byte{5, 4, 0, 9, 0, 1, 0, 200}, false},
		{"address count past the bytes", bombCCache(1<<20, 0), false},
		{"address count with no bytes after it", func() []byte { b := bombCCache(2, 0); return b }(), false},
		{"negative address count", bombCCache(1<<31, 0), false},
		// With the tail of a finished credential after the count, only the count
		// check itself can refuse these: nothing else runs out of bytes.
		{"negative address count, complete tail", append(bombCCache(1<<31, 0), make([]byte, 12)...), false},
		{"address count past the bytes, complete tail", append(bombCCache(1<<20, 0), make([]byte, 12)...), false},
		{"authorization count past the bytes", bombCCache(0, 1<<20), false},
		{"ticket longer than the bytes", func() []byte {
			b := goodCCache(4, 0, 0, 0)
			b = b[:len(b)-8]
			return append(b, 0, 0, 0xff, 0xff, 0, 0, 0, 0)
		}(), false},
		{"ticket length negative", func() []byte {
			b := goodCCache(4, 0, 0, 0)
			b = b[:len(b)-8]
			return append(b, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0)
		}(), false},
	} {
		err := checkCCache(tc.b)
		if tc.ok && err != nil {
			t.Errorf("%s: refused: %v", tc.name, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

func TestCheckCCacheCountEdges(t *testing.T) {
	// An address entry is at least 6 bytes (type 2, length 4): n entries of
	// exactly that size fit, one more entry does not.
	for _, tc := range []struct {
		addrs int
		count int // the count written, which may promise more than is there
		ok    bool
	}{
		{3, 3, true},
		{3, 4, false},
	} {
		c := &ccBuilder{}
		c.raw(5, 4).u16(0)
		c.principal(0, 0, nil, true).principal(0, 0, nil, true).principal(0, 0, nil, true)
		c.u16(0).u32(0).zero(16).raw(0).zero(4)
		c.u32(uint32(tc.count))
		for i := 0; i < tc.addrs; i++ {
			c.u16(0).u32(0)
		}
		c.u32(0).u32(0).u32(0) // no authorization data, empty tickets
		err := checkCCache(c.b)
		if (err == nil) != tc.ok {
			t.Errorf("%d entries, count %d: error %v, want ok=%v", tc.addrs, tc.count, err, tc.ok)
		}
	}
}

func TestCheckCCacheAcceptsTheRealFixtures(t *testing.T) {
	for _, tc := range fixtureCases {
		if err := checkCCache(fixture(t, tc.file+".ccache")); err != nil {
			t.Errorf("%s: %v", tc.file, err)
		}
	}
}

func TestCheckCCacheRefusesTruncations(t *testing.T) {
	cc := fixture(t, "MIT_krb5kdc-none.ccache")
	for n := 0; n < len(cc)-1; n += 7 {
		if checkCCache(cc[:n]) == nil && n < 40 {
			t.Errorf("a %d byte prefix of a ccache was accepted", n)
		}
	}
}
