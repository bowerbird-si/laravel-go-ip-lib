package iplib

import (
	"math"
	"math/big"
	"strconv"
	"strings"
)

// Kind distinguishes PHP Single, Subnet and Pattern.
type Kind uint8

const (
	// Single is one bare address.
	Single Kind = iota
	// Subnet is CIDR syntax, e.g. ::/0.
	Subnet
	// Pattern has trailing wildcards, e.g. 10.*.
	Pattern
)

// Range is a closed network interval, for example ParseRange("10.*",0).
type Range struct {
	start, end Address
	prefix     int
	kind       Kind
}

// Network constructs a PHP Subnet by clearing host bits.
func Network(a Address, p int) (Range, error) {
	if !a.ip.IsValid() || p < 0 || p > a.BitLen() {
		return Range{}, ErrInvalid
	}
	net, _ := a.ip.Prefix(p)
	start := Address{net.Masked().Addr()}
	host := new(big.Int).Lsh(big.NewInt(1), uint(a.BitLen()-p))
	host.Sub(host, big.NewInt(1))
	end, _ := start.with(host.Or(start.number(), host))
	return Range{start, end, p, Subnet}, nil
}

// FromAddress constructs Single::fromAddress, preserving the address family.
func FromAddress(a Address) Range { return Range{a, a, a.BitLen(), Single} }

// SixToFourRange implements Subnet::get6to4 (2002::/16).
func SixToFourRange() Range { r, _ := ParseRange("2002::/16", 0); return r }

// ParseRange implements Factory::parseRangeString. For example, 10.* expands to 10.*.*.*.
func ParseRange(s string, f Flags) (Range, error) {
	if len(s) > 4096 {
		return Range{}, ErrLimit
	}
	if h, t, ok := strings.Cut(s, "/"); ok && len(t) <= 9 && digits(t) {
		if f&Compact != 0 && !strings.Contains(h, ":") {
			h += strings.Repeat(".0", max(0, 3-strings.Count(h, ".")))
		}
		if a, e := ParseAddress(h, f); e == nil {
			p, _ := strconv.Atoi(t)
			if r, e := Network(a, p); e == nil {
				return r, nil
			}
		}
	}
	if strings.HasSuffix(s, "*") {
		sep, unit, count := ".", 8, 4
		if strings.HasSuffix(s, ":*") {
			sep, unit, count = ":", 16, 8
		}
		parts := strings.Split(s, sep)
		j := len(parts)
		for j > 0 && parts[j-1] == "*" {
			j--
			parts[j] = "0"
		}
		if j == 0 && len(parts) != count {
			return Range{}, ErrInvalid
		}
		if unit == 8 {
			for len(parts) < 4 {
				parts = append(parts, "0")
			}
		}
		fixed := strings.Join(parts[:j], sep)
		valid := !strings.Contains(fixed, "*")
		if unit == 16 {
			valid = strings.Trim(fixed, "0123456789abcdefABCDEF:") == ""
		}
		if j < len(parts) && len(parts)-j <= count && valid {
			a, e := ParseAddress(strings.Join(parts, sep), f)
			if e == nil && a.BitLen() == count*unit {
				r, _ := Network(a, unit*(count-len(parts)+j))
				r.kind = Pattern
				return r, nil
			}
		}
	}
	a, e := ParseAddress(s, f)
	if e != nil {
		return Range{}, e
	}
	return FromAddress(a), nil
}

// Kind returns the PHP range class, e.g. Pattern.
func (r Range) Kind() Kind { return r.kind }

// Start implements getStartAddress, including the network address.
func (r Range) Start() Address { return r.start }

// End implements getEndAddress, including broadcast.
func (r Range) End() Address { return r.end }

// Prefix implements getNetworkPrefix, e.g. 8 for 10.*.
func (r Range) Prefix() int { return r.prefix }

// Contains implements contains. Mapped addresses keep their IPv6 family.
func (r Range) Contains(a Address) bool {
	return a.ip.IsValid() && r.start.Family() == a.Family() && r.start.ip.Compare(a.ip) <= 0 && r.end.ip.Compare(a.ip) >= 0
}

// ContainsRange implements containsRange, checking both endpoints.
func (r Range) ContainsRange(b Range) bool { return r.Contains(b.start) && r.Contains(b.end) }

// AsSubnet implements asSubnet, e.g. 10.0.0.0/8.
func (r Range) AsSubnet() Range { r.kind = Subnet; return r }

// AsPattern implements asPattern for whole octets or IPv6 words.
func (r Range) AsPattern() (Range, bool) {
	unit := 8
	if r.start.ip.Is6() {
		unit = 16
	}
	if r.prefix%unit != 0 || !r.start.ip.IsValid() {
		return Range{}, false
	}
	r.kind = Pattern
	return r, true
}

// Mask implements getSubnetMask for IPv4. IPv6 returns the zero value.
func (r Range) Mask() Address {
	if !r.start.ip.Is4() {
		return Address{}
	}
	v, _ := ParseAddress("255.255.255.255", 0)
	return v.Shift(r.prefix - 32)
}

// String implements toString(false), for example 2001:db8::*.
func (r Range) String() string { return r.Format(false) }

// Format implements toString(long), retaining IPv4 pattern spelling.
func (r Range) Format(long bool) string {
	a := r.start
	s := a.String()
	if long {
		s = a.Comparable()
	}
	if r.kind == Subnet {
		return s + "/" + strconv.Itoa(r.prefix)
	}
	if r.kind != Pattern || r.prefix == a.BitLen() {
		return s
	}
	if a.ip.Is4() {
		p := strings.Split(a.String(), ".")
		for i := r.prefix / 8; i < 4; i++ {
			p[i] = "*"
		}
		return strings.Join(p, ".")
	}
	w, _ := a.Words()
	k := r.prefix / 16
	p := strings.Split(a.Comparable(), ":")
	best, length, run := 0, 1, 0
	for i, v := range w {
		if i >= k {
			p[i] = "*"
		} else if !long {
			p[i] = strconv.FormatUint(uint64(v), 16)
			if v == 0 {
				run++
				if run > length {
					best, length = i-run+1, run
				}
			} else {
				run = 0
			}
		}
	}
	if length > 1 {
		return strings.Join(p[:best], ":") + "::" + strings.Join(p[best+length:], ":")
	}
	return strings.Join(p, ":")
}

// ExactSize implements getExactSize as decimal text including 2^128.
func (r Range) ExactSize() string {
	return new(big.Int).Lsh(big.NewInt(1), uint(r.start.BitLen()-r.prefix)).String()
}

// Size implements getSize as a power of two, e.g. 256 for /24.
func (r Range) Size() float64 { return math.Ldexp(1, r.start.BitLen()-r.prefix) }

// Offset implements getAddressAtOffset. "-1" selects the last address.
func (r Range) Offset(s string) (Address, error) {
	if len(s) > 4096 {
		return Address{}, ErrLimit
	}
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return Address{}, ErrInvalid
	}
	base := r.start
	if n.Sign() < 0 {
		base = r.end
		n.Add(n, big.NewInt(1))
	}
	a, e := base.with(n.Add(n, base.number()))
	if e != nil || !r.Contains(a) {
		return Address{}, ErrInvalid
	}
	return a, nil
}

// Split implements split, e.g. Split(24,true) forces CIDR results.
func (r Range) Split(p int, force bool) ([]Range, error) {
	if !r.start.ip.IsValid() || p < r.prefix || p > r.start.BitLen() {
		return nil, ErrInvalid
	}
	if p-r.prefix > 16 {
		return nil, ErrLimit
	}
	if p == r.prefix {
		if force {
			r = r.AsSubnet()
		}
		return []Range{r}, nil
	}
	out := make([]Range, 1<<(p-r.prefix))
	a := r.start
	for i := range out {
		sub, _ := Network(a, p)
		if !force && r.kind == Pattern {
			if pat, ok := sub.AsPattern(); ok {
				sub = pat
			}
		}
		out[i] = sub
		if sub.end == r.end {
			return out[:i+1], nil
		}
		a = sub.end.Next()
	}
	return out, nil
}

// ReverseDNS implements getReverseDNSLookupName for octet and nibble zones.
func (r Range) ReverseDNS() []string {
	if !r.start.ip.IsValid() {
		return nil
	}
	unit, base := 8, 10
	if r.start.ip.Is6() {
		unit, base = 4, 16
	}
	host := r.start.BitLen() - r.prefix
	labels := strings.Split(r.start.ReverseDNS(), ".")[host/unit:]
	out := []string{strings.Join(labels, ".")}
	n, _ := strconv.ParseInt(labels[0], base, 32)
	for i := 1; i < 1<<(host%unit); i++ {
		labels[0] = strconv.FormatInt(n+int64(i), base)
		out = append(out, strings.Join(labels, "."))
	}
	return out
}

// Cover implements getRangeFromAddresses and getRangeFromBoundaries.
// Pass one address for a missing boundary.
func Cover(items ...Address) (Range, error) {
	if len(items) == 0 || !items[0].ip.IsValid() {
		return Range{}, ErrInvalid
	}
	a := items[0]
	p := a.BitLen()
	for _, v := range items {
		if v.Family() != a.Family() {
			return Range{}, ErrInvalid
		}
		p = min(p, a.BitLen()-new(big.Int).Xor(a.number(), v.number()).BitLen())
	}
	if p == a.BitLen() {
		return FromAddress(a), nil
	}
	return Network(a, p)
}

// Blocks implements getRangesFromBoundaries. Reversed inputs are accepted.
func Blocks(a, b Address) ([]Range, error) {
	if !a.ip.IsValid() || a.Family() != b.Family() {
		return nil, ErrInvalid
	}
	if b.ip.Less(a.ip) {
		a, b = b, a
	}
	var out []Range
	for {
		p := 0
		if n := a.number(); n.Sign() != 0 {
			p = a.BitLen() - int(n.TrailingZeroBits())
		}
		sub, _ := Network(a, p)
		for b.ip.Less(sub.end.ip) {
			p++
			sub, _ = Network(a, p)
		}
		out = append(out, sub)
		if sub.end == b {
			return out, nil
		}
		a = sub.end.Next()
	}
}
