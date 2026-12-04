package turnstile_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(turnstile.Version != "")
	// Output: true
}
