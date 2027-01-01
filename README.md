# laravel-go-ip-lib

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-ip-lib/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-ip-lib/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-ip-lib) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-ip-lib/) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%2094%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`mlocati/ip-lib`](https://github.com/mlocati/ip-lib): IPv4 and IPv6 addresses, ranges and Laravel allowlist validation.

Check a peer against a subnet, turn a pair of endpoints into CIDR blocks or
build reverse DNS zones. The Laravel rule accepts canonical addresses only.

**Status:** alpha, 0.2.0.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-ip-lib@v0.2.0
```

```go
package iplib_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-ip-lib"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	allowed, _ := iplib.ParseRange("192.0.2.0/24", 0)
	peer, _ := iplib.ParseAddress("192.0.2.9", 0)
	fmt.Println(allowed.Contains(peer))
	// Output: true
}
```

Import `github.com/bowerbird-si/laravel-go-ip-lib/laravelip` and pair `laravelip.Rule{network}` with `rule.Required` in your form. The root package works without Laravel.

See [allowlist policy](docs/security.md) before using forwarded addresses or converting mapped addresses.

## PHP parity

<!-- kit:parity -->
Follows [mlocati/ip-lib](https://github.com/mlocati/ip-lib) 1.22.4 (commit `0e8d01dcd9c8`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 23 | 21 | 2 | 0 | 94 | 2027-01-01 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-ip-lib/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

Literals and signed decimal offsets have a 4096-byte limit. A split can return at most 65,536 networks. These limits bound work and memory. Invalid inputs return errors. Exact sizes are decimal strings, including for a single address.

## Installation and configuration

See the [guide](https://github.com/bowerbird-si/laravel-go-ip-lib/blob/main/docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-ip-lib` | `go.laravel.com` v0.7.0 | v0.7.0 | v0.7.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
5 tests · 94 PHP fixtures · 2 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-ip-lib`](https://github.com/bowerbird-si/laravel-rust-ip-lib): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [mlocati/ip-lib](https://github.com/mlocati/ip-lib). Its licence notice is in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
