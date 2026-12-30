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
