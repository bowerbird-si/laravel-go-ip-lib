package laravelip

import (
	"github.com/bowerbird-si/laravel-go-ip-lib"
	"go.laravel.com/validation"
	"testing"
)

func TestRule(t *testing.T) {
	r, _ := iplib.ParseRange("127.*", 0)
	for _, s := range []string{"127.0.0.1", "127.1", "::ffff:127.0.0.1", "0127.0.0.1", "10.0.0.1", ""} {
		err := (Rule{r}).Validate(t.Context(), validation.Field{Value: s, Present: true})
		if (err == nil) != (s == "127.0.0.1") {
			t.Error(s)
		}
	}
}
