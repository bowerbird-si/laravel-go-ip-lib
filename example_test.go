package iplib_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-ip-lib"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(iplib.Version != "")
	// Output: true
}
