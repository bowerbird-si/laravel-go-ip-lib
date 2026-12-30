package iplib

// Type is PHP Range\Type. Mixed represents a null classification.
type Type uint8

const (
	// Mixed means Unknown type.
	Mixed Type = 0
	// Unspecified means Unspecified/unknown address.
	Unspecified Type = 1
	// Reserved means Reserved/internal use only.
	Reserved Type = 2
	// ThisNetwork means Refer to source hosts on "this" network.
	ThisNetwork Type = 3
	// Loopback means Internet host loopback address.
	Loopback Type = 4
	// AnycastRelay means Relay anycast address.
	AnycastRelay Type = 5
	// LimitedBroadcast means "Limited broadcast" destination address.
	LimitedBroadcast Type = 6
	// Multicast means Multicast address assignments - Identify a group of interfaces.
	Multicast Type = 7
	// LinkLocal means "Link local" address, allocated for communication between hosts on a single link.
	LinkLocal Type = 8
	// LinkLocalUnicast means Link local unicast / Link-scoped unicast.
	LinkLocalUnicast Type = 9
	// DiscardOnly means Discard only.
	DiscardOnly Type = 10
	// Discard means Discard.
	Discard Type = 11
	// PrivateNetwork means For use in private networks.
	PrivateNetwork Type = 12
	// Public means Public address.
	Public Type = 13
	// CGNAT means Carrier-grade NAT.
	CGNAT Type = 14
)

// String implements Type::getName, e.g. "Public address".
func (t Type) String() string {
	labels := [...]string{"Unknown type", "Unspecified/unknown address", "Reserved/internal use only", "Refer to source hosts on \"this\" network", "Internet host loopback address", "Relay anycast address", "\"Limited broadcast\" destination address", "Multicast address assignments - Identify a group of interfaces", "\"Link local\" address, allocated for communication between hosts on a single link", "Link local unicast / Link-scoped unicast", "Discard only", "Discard", "For use in private networks", "Public address", "Carrier-grade NAT"}
	if int(t) >= len(labels) {
		return labels[0]
	}
	return labels[t]
}

// Assignment is an AssignedRange. Nested exceptions follow their parent.
type Assignment struct {
	Network Range
	Class   Type
}

var assigned = []Assignment{
	assign("0.0.0.0/8", ThisNetwork),
	assign("0.0.0.0/32", Unspecified),
	assign("10.0.0.0/8", PrivateNetwork),
	assign("100.64.0.0/10", CGNAT),
	assign("127.0.0.0/8", Loopback),
	assign("169.254.0.0/16", LinkLocal),
	assign("172.16.0.0/12", PrivateNetwork),
	assign("192.0.0.0/24", Reserved),
	assign("192.0.2.0/24", Reserved),
	assign("192.88.99.0/24", AnycastRelay),
	assign("192.168.0.0/16", PrivateNetwork),
	assign("198.18.0.0/15", Reserved),
	assign("198.51.100.0/24", Reserved),
	assign("203.0.113.0/24", Reserved),
	assign("224.0.0.0/4", Multicast),
	assign("240.0.0.0/4", Reserved),
	assign("255.255.255.255/32", LimitedBroadcast),
	assign("::/128", Unspecified),
	assign("::1/128", Loopback),
	assign("100::/8", Discard),
	assign("100::/64", DiscardOnly),
	assign("2000::/3", Public),
	assign("2001::/23", Reserved),
	assign("2001::/32", Public),
	assign("2001:1::1/128", Public),
	assign("2001:1::2/128", Public),
	assign("2001:1::3/128", Public),
	assign("2001:3::/32", Public),
	assign("2001:4:112::/48", Public),
	assign("2001:20::/28", Public),
	assign("2001:30::/28", Public),
	assign("2001:db8::/32", Reserved),
	assign("3fff::/20", Reserved),
	assign("fc00::/7", PrivateNetwork),
	assign("fe80::/10", LinkLocalUnicast),
	assign("ff00::/8", Multicast),
}

func assign(s string, t Type) Assignment { r, _ := ParseRange(s, 0); return Assignment{r, t} }

// ReservedRanges implements getReservedRanges as a flat list, most specific match wins.
func ReservedRanges(family int) []Assignment {
	var out []Assignment
	for _, v := range assigned {
		if v.Network.start.Family() == family {
			out = append(out, v)
		}
	}
	return out
}

// DefaultType implements getDefaultReservedRangeType, e.g. Public for IPv4.
func DefaultType(family int) Type {
	if family == 4 {
		return Public
	}
	if family == 6 {
		return Reserved
	}
	return Mixed
}

// Type implements getRangeType, including embedded IPv4 in 6to4 and mapped addresses.
func (a Address) Type() Type { return FromAddress(a).Type() }

// Type implements getRangeType. Mixed indicates a partial intersection.
func (r Range) Type() Type {
	if lo, ok := r.start.IPv4(); ok {
		if hi, ok := r.end.IPv4(); ok {
			r, _ = Cover(lo, hi)
		}
	}
	if t, ok := Classify(r, assigned); ok {
		return t
	}
	return DefaultType(r.start.Family())
}

// FamilyName implements Address Type::getName, for example "IP v6".
func (a Address) FamilyName() string {
	switch a.Family() {
	case 4:
		return "IP v4"
	case 6:
		return "IP v6"
	}
	return "Unknown type"
}

// Classify applies PHP AssignedRange rules to a network, or FromAddress(peer)
// for one host. Pass nested exceptions after their parent. A partial overlap
// returns Mixed and true. A disjoint network returns false.
func Classify(r Range, assignments []Assignment) (Type, bool) {
	var class Type
	found := false
	for _, v := range assignments {
		if v.Network.ContainsRange(r) {
			class = v.Class
			found = true
		} else if r.ContainsRange(v.Network) {
			return Mixed, true
		}
	}
	return class, found
}
