// SPDX-License-Identifier: BSD-3-Clause

package samba

import (
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/credentials"
)

// corpusBytes reads a `go test fuzz v1` corpus file holding one []byte.
func corpusBytes(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(raw), "\n")
	rest = strings.TrimSpace(rest)
	rest = strings.TrimSuffix(strings.TrimPrefix(rest, "[]byte("), ")")
	s, err := strconv.Unquote(rest)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return []byte(s)
}

// The committed seed must be the OOM, not a nearby recovered panic: it was once
// two zero bytes too long, so gokrb5 read the count as 0x7fff.
func TestAddrCountBombSeedHoldsTheCount(t *testing.T) {
	got := corpusBytes(t, "testdata/fuzz/FuzzTicketTypes/addrcount-bomb")
	want := bombCCache(0x7fffffff, 0)
	if string(got) != string(want) {
		t.Fatalf("seed is %d bytes, want the %d of bombCCache(0x7fffffff, 0)", len(got), len(want))
	}
	if c := binary.BigEndian.Uint32(got[len(got)-4:]); c != 0x7fffffff {
		t.Errorf("address count %#x", c)
	}
}

// goodNative is a credential cache of version 1 or 2 (native byte order).
func goodNative(version byte) []byte {
	b := []byte{5, version}
	u32 := func(v uint32) { b = binary.NativeEndian.AppendUint32(b, v) }
	princ := func() {
		if version != 1 {
			u32(1) // name type
		}
		if version == 1 {
			u32(2) // components including the realm
		} else {
			u32(1)
		}
		u32(2)
		b = append(b, "ab"...)
		u32(3)
		b = append(b, "abc"...)
	}
	princ() // default
	princ() // client
	princ() // server
	b = binary.NativeEndian.AppendUint16(b, 18)
	u32(2)
	b = append(b, 0, 0)
	b = append(b, make([]byte, 16+1+4)...)
	u32(0) // addresses
	u32(0) // authorization data
	u32(0) // ticket
	u32(0) // second ticket
	return b
}

func TestCheckCCacheVersions1And2(t *testing.T) {
	for _, v := range []byte{1, 2} {
		b := goodNative(v)
		if err := checkCCache(b); err != nil {
			t.Errorf("version %d refused: %v", v, err)
		}
		var cc credentials.CCache
		if err := cc.Unmarshal(b); err != nil || len(cc.Credentials) != 1 {
			t.Errorf("version %d: gokrb5 gives %d credentials, %v", v, len(cc.Credentials), err)
		}
		if err := checkCCache(b[:len(b)-1]); err == nil {
			t.Errorf("version %d truncated by one byte accepted", v)
		}
	}
}

// Every proper prefix of a real cache ends inside a field the walk must not
// run past, except where it ends between two credentials.
func TestCheckCCacheEveryPrefix(t *testing.T) {
	for _, file := range []string{"MIT_krb5kdc-none.ccache", "go-authn_kdc-none.ccache"} {
		cc := fixture(t, file)
		if err := checkCCache(cc); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for n := 0; n < len(cc); n++ {
			err := checkCCache(cc[:n])
			if err != nil && !errors.Is(err, errCCacheShape) {
				t.Fatalf("%s[:%d]: %v", file, n, err)
			}
		}
		// A prefix that checkCCache accepts must also decode in gokrb5 without
		// a panic (an accepted prefix ends on a credential boundary).
		for n := 0; n < len(cc); n++ {
			if checkCCache(cc[:n]) == nil {
				func() {
					defer func() {
						if r := recover(); r != nil {
							t.Errorf("%s[:%d] accepted, then gokrb5 panicked: %v", file, n, r)
						}
					}()
					var c credentials.CCache
					_ = c.Unmarshal(cc[:n])
				}()
			}
		}
	}
}

func TestCheckCCacheRefusesAnOversizedInput(t *testing.T) {
	// Well formed but for its size: only the cap refuses the second.
	base := len(goodCCache(4, 0, 0, 0))
	if err := checkCCache(goodCCache(4, 0, 0, maxCCache-base)); err != nil {
		t.Errorf("a cache of exactly the cap: %v", err)
	}
	if err := checkCCache(goodCCache(4, 0, 0, maxCCache-base+1)); !errors.Is(err, errCCacheShape) {
		t.Errorf("a cache one byte over the cap: %v", err)
	}
}
