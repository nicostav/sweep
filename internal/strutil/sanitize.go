// Package strutil collects small string helpers shared by adapters.
package strutil

import "strings"

// Sanitize replaces characters that are awkward in file names (IPv6
// colons, slashes, spaces).
func Sanitize(s string) string {
	r := strings.NewReplacer(":", "-", "/", "-", " ", "_", "\\", "-")
	return r.Replace(s)
}
