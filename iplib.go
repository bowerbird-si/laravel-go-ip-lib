package iplib

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Flags combines PHP ParseStringFlag values, for example Port|ZoneID.
type Flags uint8

const (
	// Port allows an IPv4 port or a bracketed IPv6 port.
	Port Flags = 1 << iota
	// ZoneID strips an IPv6 suffix starting at %.
	ZoneID
	// NonDecimal reads leading zero as octal and 0x as hexadecimal.
	NonDecimal
	// Compact pads IPv4 subnet addresses on the right.
	Compact
	// Short permits one to four IPv4 fields.
	Short
	// Reverse parses full reverse DNS names.
	Reverse
)

// ErrInvalid reports a malformed address, range, offset or prefix.
var ErrInvalid = errors.New("iplib: invalid input or out of bounds")

// ErrLimit reports text over 4096 bytes or a split over 65536 parts.
var ErrLimit = errors.New("iplib: input or split exceeds limit")

// Address retains the original family, even for ::ffff:127.0.0.1.
// The zero value is invalid. Use ParseAddress or FromBytes.
type Address struct{ ip netip.Addr }

// FromBytes implements Factory::addressFromBytes for 4 or 16 bytes.
func FromBytes(b []byte) (Address, error) {
	ip, ok := netip.AddrFromSlice(b)
	if !ok {
		return Address{}, ErrInvalid
	}
	return Address{ip}, nil
}

// FromWords implements IPv6::fromWords for eight network-order words.
func FromWords(w [8]uint16) Address {
	var b [16]byte
	for i, x := range w {
		binary.BigEndian.PutUint16(b[i*2:], x)
	}
	return Address{netip.AddrFrom16(b)}
}
func digits(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
func parse4(s string, f Flags) (Address, error) {
	var b [4]byte
	parts := strings.Split(s, ".")
	if len(parts) > 4 || len(parts) != 4 && f&Short == 0 {
		return Address{}, ErrInvalid
	}
	for i, x := range parts {
		base := 10
		if f&NonDecimal != 0 && strings.HasPrefix(x, "0") {
			base = 8
			if t := strings.TrimLeft(x, "0"); len(t) > 0 && (t[0] == 'x' || t[0] == 'X') {
				base = 16
				x = t[1:]
			}
		}
		width := 8
		if i == len(parts)-1 {
			width = 8 * (4 - i)
		}
		n, err := strconv.ParseUint(x, base, width)
		if err != nil {
			return Address{}, ErrInvalid
		}
		for j := i + width/8 - 1; j >= i; j-- {
			b[j] = byte(n)
			n >>= 8
		}
	}
	return Address{netip.AddrFrom4(b)}, nil
}
func rdns(s string) (Address, error) {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if v, ok := strings.CutSuffix(s, ".in-addr.arpa"); ok {
		parts := strings.Split(v, ".")
		for _, p := range parts {
			if len(p) > 3 || len(p) == 3 && p[0] == '0' {
				return Address{}, ErrInvalid
			}
		}
		slices.Reverse(parts)
		return parse4(strings.Join(parts, "."), 0)
	}
	if v, ok := strings.CutSuffix(s, ".ip6.arpa"); ok {
		parts := strings.Split(v, ".")
		if len(parts) != 32 {
			return Address{}, ErrInvalid
		}
		for _, p := range parts {
			if len(p) != 1 {
				return Address{}, ErrInvalid
			}
		}
		slices.Reverse(parts)
		if b, err := hex.DecodeString(strings.Join(parts, "")); err == nil {
			return FromBytes(b)
		}
	}
	return Address{}, ErrInvalid
}

// ParseAddress implements Factory::parseAddressString. For example, use Short for 127.1.
func ParseAddress(s string, f Flags) (Address, error) {
	if len(s) > 4096 {
		return Address{}, ErrLimit
	}
	if f&Reverse != 0 && strings.Contains(s, ".") {
		if a, e := rdns(s); e == nil {
			return a, nil
		}
	}
	if !strings.Contains(s, ":") {
		return parse4(s, f)
	}
	if strings.Contains(s, ":::") {
		return Address{}, ErrInvalid
	}
	if f&Port != 0 {
		if head, tail, _ := strings.Cut(s, ":"); digits(tail) {
			return parse4(head, f)
		}
		if i := strings.LastIndex(s, "]:"); i > 1 && s[0] == '[' && digits(s[i+2:]) && !strings.Contains(s, "\n") {
			s = s[1:i]
		}
	}
	if f&ZoneID != 0 {
		s, _, _ = strings.Cut(s, "%")
	}
	if strings.Contains(s, "%") {
		return Address{}, ErrInvalid
	}
	if strings.Contains(s, ".") {
		i := strings.LastIndexByte(s, ':') + 1
		for _, p := range strings.Split(s[i:], ".") {
			if len(p) > 3 {
				return Address{}, ErrInvalid
			}
		}
		v, e := parse4(s[i:], 0)
		if e != nil {
			return Address{}, e
		}
		s = s[:i] + v.String()
	}
	ip, e := netip.ParseAddr(s)
	if e != nil || !ip.Is6() {
		return Address{}, ErrInvalid
	}
	return Address{ip}, nil
}

// String implements toString(false), for example "::1".
func (a Address) String() string {
	if !a.ip.IsValid() {
		return ""
	}
	return a.ip.String()
}

// Bytes returns getBytes in network order, for example four bytes for IPv4.
func (a Address) Bytes() []byte { return a.ip.AsSlice() }

// Words returns IPv6 getWords and false for IPv4.
func (a Address) Words() (w [8]uint16, ok bool) {
	if a.ip.Is6() {
		b := a.Bytes()
		for i := range w {
			w[i] = binary.BigEndian.Uint16(b[2*i:])
		}
		ok = true
	}
	return
}

// Family returns getAddressType (4, 6 or zero for an invalid value).
func (a Address) Family() int {
	if a.ip.Is4() {
		return 4
	}
	if a.ip.Is6() {
		return 6
	}
	return 0
}

// BitLen implements getNumberOfBits, 32 or 128.
func (a Address) BitLen() int { return a.ip.BitLen() }
func (a Address) format(format, sep string) string {
	var p []string
	for _, v := range a.Bytes() {
		p = append(p, fmt.Sprintf(format, v))
	}
	return strings.Join(p, sep)
}

// Bits implements getBits, for example 32 binary digits for IPv4.
func (a Address) Bits() string { return a.format("%08b", "") }

// Comparable implements getComparableString and toString(true), e.g. 001.002.003.004.
func (a Address) Comparable() string {
	if a.ip.Is6() {
		return a.ip.StringExpanded()
	}
	return a.format("%03d", ".")
}

// Octal implements IPv4::toOctal, e.g. 0177.00.00.01. IPv6 returns "".
func (a Address) Octal(long bool) string {
	if !a.ip.Is4() {
		return ""
	}
	if long {
		return a.format("%04o", ".")
	}
	return a.format("0%o", ".")
}

// Hexadecimal implements IPv4::toHexadecimal, e.g. 0x7f.0x0.0x0.0x1.
func (a Address) Hexadecimal(long bool) string {
	if !a.ip.Is4() {
		return ""
	}
	if long {
		return a.format("0x%02x", ".")
	}
	return a.format("0x%x", ".")
}

// Mixed implements IPv6::toMixedIPv6IPv4String, e.g. ::0.0.0.1.
func (a Address) Mixed(long6, long4 bool) string {
	if !a.ip.Is6() {
		return ""
	}
	b := a.Bytes()
	v, _ := FromBytes(b[12:])
	binary.BigEndian.PutUint32(b[12:], 0xffffffff)
	head, _ := FromBytes(b)
	s := head.String()
	if long6 {
		s = head.Comparable()
	}
	t := v.String()
	if long4 {
		t = v.Comparable()
	}
	return strings.TrimSuffix(strings.TrimSuffix(s, "255.255.255.255"), "ffff:ffff") + t
}

// IPv4 implements toIPv4 for mapped and 6to4 addresses only.
func (a Address) IPv4() (Address, bool) {
	if a.ip.Is4In6() {
		return Address{a.ip.Unmap()}, true
	}
	if b := a.Bytes(); len(b) == 16 && b[0] == 32 && b[1] == 2 {
		v, _ := FromBytes(b[2:6])
		return v, true
	}
	return Address{}, false
}

// Mapped implements toIPv6IPv4Mapped, e.g. ::ffff:127.0.0.1.
func (a Address) Mapped() Address {
	if !a.ip.Is4() {
		return a
	}
	return Address{netip.AddrFrom16(a.ip.As16())}
}

// SixToFour implements IPv4::toIPv6, e.g. 2002:7f00:1::.
func (a Address) SixToFour() Address {
	if !a.ip.Is4() {
		return a
	}
	b := [16]byte{32, 2}
	copy(b[2:], a.Bytes())
	return Address{netip.AddrFrom16(b)}
}

// ReverseDNS returns getReverseDNSLookupName without a final dot.
func (a Address) ReverseDNS() string {
	if !a.ip.IsValid() {
		return ""
	}
	parts := strings.Split(a.String(), ".")
	suffix := ".in-addr.arpa"
	if a.ip.Is6() {
		parts = strings.Split(hex.EncodeToString(a.Bytes()), "")
		suffix = ".ip6.arpa"
	}
	slices.Reverse(parts)
	return strings.Join(parts, ".") + suffix
}
func (a Address) number() *big.Int { return new(big.Int).SetBytes(a.Bytes()) }
func (a Address) with(n *big.Int) (Address, error) {
	if !a.ip.IsValid() || n.Sign() < 0 || n.BitLen() > a.BitLen() {
		return Address{}, ErrInvalid
	}
	return FromBytes(n.FillBytes(make([]byte, a.BitLen()/8)))
}

// Offset implements getAddressAtOffset with signed decimal text, e.g. "-1".
func (a Address) Offset(s string) (Address, error) {
	if len(s) > 4096 {
		return Address{}, ErrLimit
	}
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return Address{}, ErrInvalid
	}
	return a.with(n.Add(n, a.number()))
}

// Next implements getNextAddress and returns an invalid address on overflow.
func (a Address) Next() Address { return Address{a.ip.Next()} }

// Previous implements getPreviousAddress and returns an invalid address on underflow.
func (a Address) Previous() Address { return Address{a.ip.Prev()} }

// Add implements add, rejecting overflow and mixed families.
func (a Address) Add(b Address) (Address, error) {
	if a.Family() != b.Family() {
		return Address{}, ErrInvalid
	}
	return a.with(new(big.Int).Add(a.number(), b.number()))
}

// Shift implements shift. Positive counts shift right, negative counts left.
func (a Address) Shift(n int) Address {
	b := a.number()
	w := a.BitLen()
	switch {
	case n >= w || n <= -w:
		b.SetInt64(0)
	case n > 0:
		b.Rsh(b, uint(n))
	default:
		b.Lsh(b, uint(-n))
		b.Mod(b, new(big.Int).Lsh(big.NewInt(1), uint(w)))
	}
	v, _ := a.with(b)
	return v
}

// Matches implements matches, for example peer.Matches(network).
func (a Address) Matches(r Range) bool { return r.Contains(a) }
