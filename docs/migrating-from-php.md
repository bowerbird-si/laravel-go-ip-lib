# Migrating from PHP

Pass zero flags for the factory defaults. Combine flags with bitwise OR.
For the older address factory defaults, enable both port and zone parsing.

| PHP | Go |
| --- | --- |
| Factory::parseAddressString | ParseAddress |
| Factory::parseRangeString | ParseRange |
| Factory::addressFromBytes | FromBytes |
| getRangeFromBoundaries, getRangeFromAddresses | Cover |
| getRangesFromBoundaries | Blocks |
| getComparableString | Comparable |
| getRangeType | Type |
| toIPv6, toIPv6IPv4Mapped, toIPv4 | SixToFour, Mapped, IPv4 |
| getReverseDNSLookupName | ReverseDNS |

The six flags in bit order are `Port`, `ZoneID`, `NonDecimal`, `Compact`, `Short`, `Reverse`.
Compact pads subnet fields on the right, so `10.2/16` starts at `10.2.0.0`.
Short syntax puts the remaining bits in the last field, so `10.2` means `10.0.0.2`.
Reverse parsing requires a complete address name.

## Differences from PHP

Literals and signed decimal offsets have a 4096-byte limit. A split can return at most 65,536 networks. These limits bound work and memory. Invalid inputs return errors. Exact sizes are decimal strings, including for a single address.

Use a one-element cover for a missing boundary and convert it to a subnet for
the corresponding one-block list. Compare endpoints through the address methods.
Reserved assignments list exceptions after their parent. A network crossing a
classification boundary has the Mixed type.
