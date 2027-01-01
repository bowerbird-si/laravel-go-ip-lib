package iplib

import (
	"bufio"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestPHP(t *testing.T) {
	path := os.Getenv("IPLIB_CASES")
	if path == "" {
		path = "testdata/conformance/addresses.jsonl"
	}
	file, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer file.Close()
	sc := bufio.NewScanner(file)
	count := 0
	for sc.Scan() {
		var c struct {
			ID, Input, Peer string
			Flags           Flags
			Blocks          bool
			Expected        map[string]any
		}
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		count++
		out := map[string]any{}
		a, e := ParseAddress(c.Input, c.Flags)
		b, _ := ParseAddress(c.Peer, c.Flags)
		if e == nil {
			v, _ := a.Add(b)
			x, _ := a.Offset("-1001")
			vals := []any{a.String(), a.Comparable(), a.Bits(), a.ReverseDNS(), a.Next().String(), a.Previous().String(), a.Shift(-7).String(), a.Shift(9).String(), v.String(), x.String()}
			if a.Family() == 4 {
				vals = append(vals, a.Octal(false), a.Octal(true), a.Hexadecimal(false), a.Hexadecimal(true), a.SixToFour().String(), a.Mapped().String())
			} else {
				v, _ := a.IPv4()
				vals = append(vals, v.String(), a.Mixed(false, false), a.Mixed(true, true))
				w, _ := a.Words()
				if FromWords(w) != a {
					t.Fatal(c.ID)
				}
			}
			if back, _ := FromBytes(a.Bytes()); back != a {
				t.Fatal(c.ID)
			}
			out["address"] = vals
			if r, e := Cover(a, b); e == nil {
				out["cover"] = r.String()
				if c.Blocks {
					rs, _ := Blocks(a, b)
					out["blocks"] = spell(rs)
				}
			}
		}
		if r, e := ParseRange(c.Input, c.Flags); e == nil {
			pat, _ := r.AsPattern()
			x, _ := r.Offset("-2")
			y, _ := r.Offset("2")
			class := ""
			if k := r.Type(); k != Mixed {
				class = strconv.Itoa(int(k))
			}
			matches := "no"
			if b.Matches(r) {
				matches = "yes"
			}
			out["range"] = []any{r.String(), r.Format(true), r.Start().Comparable(), r.End().Comparable(), r.Mask().String(), r.AsSubnet().String(), pat.String(), r.ExactSize(), class, x.String(), y.String(), matches}
			var dns []any
			for _, s := range r.ReverseDNS() {
				dns = append(dns, s)
			}
			out["dns"] = dns
			parts, e := r.Split(min(r.Prefix()+1, r.Start().BitLen()), false)
			if e != nil {
				t.Fatal(e)
			}
			out["split"] = spell(parts)
			for _, sub := range parts {
				if !r.ContainsRange(sub) && !sub.Contains(r.Start()) {
					t.Fatal(c.ID)
				}
			}
		}
		if !reflect.DeepEqual(out, c.Expected) {
			t.Errorf("%s %q flags %d: got %v want %v", c.ID, c.Input, c.Flags, out, c.Expected)
		}
	}
	if sc.Err() != nil || count == 0 {
		t.Fatal(sc.Err())
	}
}
func spell(rs []Range) []any {
	var s []any
	for _, r := range rs {
		s = append(s, r.String())
	}
	return s
}
func TestBounds(t *testing.T) {
	zoned, err := ParseRange("fe80::1%en0:*", ZoneID)
	if err != nil || zoned.Kind() != Single || zoned.Start() != zoned.End() || zoned.Start().String() != "fe80::1" {
		t.Fatal(zoned, err)
	}
	if _, err := ParseRange("[::1]:*", Port); err != ErrInvalid {
		t.Fatal(err)
	}
	r, _ := ParseRange("::/0", 0)
	if _, e := r.Split(128, false); e != ErrLimit {
		t.Fatal(e)
	}
	for _, p := range []int{math.MinInt, math.MaxInt, -1, 129} {
		if _, e := r.Split(p, true); e != ErrInvalid {
			t.Fatal(p)
		}
	}
	for _, n := range []int{1024, 2048, 4096, 4097} {
		s := strings.Repeat("0", n)
		_, e := ParseAddress(s, Short)
		if (e == nil) != (n <= 4096) {
			t.Fatal(n, e)
		}
	}
	if a, e := r.Offset("-" + r.ExactSize()); e != nil || a != r.Start() {
		t.Fatal(e)
	}
	if _, e := r.Offset(r.ExactSize()); e == nil {
		t.Fatal("overflow")
	}
	if rs, e := Blocks(r.End(), r.Start()); e != nil || len(rs) != 1 || rs[0] != r {
		t.Fatal(rs)
	}
	for _, v := range append(ReservedRanges(4), ReservedRanges(6)...) {
		if v.Network.Start().Family() == 0 {
			t.Fatal(v)
		}
	}
}
func FuzzAddress(f *testing.F) {
	f.Add("::ffff:127.0.0.1", uint8(63))
	f.Fuzz(func(t *testing.T, s string, flags uint8) {
		if a, e := ParseAddress(s, Flags(flags)); e == nil {
			b, e := ParseAddress(a.String(), 0)
			if e != nil || a != b {
				t.Fatal(a)
			}
		}
	})
}
func FuzzRange(f *testing.F) {
	f.Add("2001:db8::*", uint8(63))
	f.Fuzz(func(t *testing.T, s string, flags uint8) {
		if r, e := ParseRange(s, Flags(flags)); e == nil {
			b, e := ParseRange(r.AsSubnet().String(), 0)
			if e != nil || !b.ContainsRange(r) || b.End() != r.End() {
				t.Fatal(r)
			}
		}
	})
}
func TestAssignments(t *testing.T) {
	for _, c := range []struct {
		s    string
		want Type
	}{
		{"0.0.0.0", Unspecified}, {"0.0.0.1", ThisNetwork}, {"255.255.255.255", LimitedBroadcast}, {"100.64.0.0", CGNAT}, {"192.88.99.1", AnycastRelay}, {"100::1", DiscardOnly}, {"100:1::", Discard}, {"2001:2::", Reserved}, {"2001:3::", Public}, {"2001:1::3", Public}, {"3fff::1", Reserved}, {"ff00::", Multicast}, {"fc00::", PrivateNetwork}, {"fe80::", LinkLocalUnicast}, {"169.254.0.1", LinkLocal}, {"::ffff:127.0.0.1", Loopback}, {"::127.0.0.1", Reserved}, {"2002:7f00:1::", Loopback}} {
		a, e := ParseAddress(c.s, 0)
		if e != nil || a.Type() != c.want || a.FamilyName() == "" || a.Type().String() == "" {
			t.Error(c.s, a.Type())
		}
	}
	r := SixToFourRange()
	if r.Size() != math.Ldexp(1, 112) || r.Type() != Mixed {
		t.Fatal(r)
	}
	if _, ok := Classify(r, ReservedRanges(4)); ok {
		t.Fatal("mixed families")
	}
	network, _ := ParseRange("10.*", 0)
	parts, e := network.Split(16, false)
	if e != nil || len(parts) != 256 || parts[255].String() != "10.255.*.*" {
		t.Fatal(e)
	}
	parts, e = network.Split(16, true)
	if e != nil || parts[255].String() != "10.255.0.0/16" {
		t.Fatal(e)
	}
}
