// Package laravelip adds IP allowlists to Laravel validation.
package laravelip

import (
	"context"
	"github.com/bowerbird-si/laravel-go-ip-lib"
	"go.laravel.com/validation"
)

// Rule checks canonical literals against configured networks.
// Use Rule{office, vpn} with a required field. An empty list denies all.
type Rule []iplib.Range

// Validate implements Laravel validation using PHP matches on canonical input.
func (r Rule) Validate(_ context.Context, field validation.Field) error {
	if s, ok := field.Value.(string); ok {
		a, err := iplib.ParseAddress(s, 0)
		if err == nil && s == a.String() {
			for _, network := range r {
				if network.Contains(a) {
					return nil
				}
			}
		}
	}
	return field.Fail("The :attribute must be an allowed IP address.")
}
