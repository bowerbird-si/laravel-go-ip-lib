# Check a peer address

Install the package and validate an IP address with Laravel 0.7.

```sh
go get github.com/bowerbird-si/laravel-go-ip-lib@v0.2.0
```

Parse the allowed network once. Reject configuration errors before accepting traffic.
This example uses a fixed documentation network.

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
The rule compares each literal to its canonical spelling. An empty list denies every address.
Read [Allowlist policy](security.md) before enabling optional syntax.
