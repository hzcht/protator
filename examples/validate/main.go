// Command validate is a small example of the public proxy API: it validates
// proxy lines with the built-in defaults and opens one connection through a
// chosen proxy.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/hzcht/protator/proxy"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	lines := []string{"http://proxy.example:8080", "socks5://203.0.113.10:1080"}
	for _, res := range proxy.Validate(ctx, nil, lines) {
		if res.Err != nil {
			fmt.Printf("%s: %v\n", res.Line, res.Err)
			continue
		}
		fmt.Printf("%s: OK %s %s:%d\n", res.Line, res.Proxy.Schema, res.Proxy.Host, res.Proxy.Port)
	}
	// Dial through a single proxy (replace with a live address):
	if conn, err := proxy.DialThrough(ctx, os.Getenv("PROXY_URL"), "tcp", "example.com:443"); err == nil {
		defer func() { _ = conn.Close() }()
		fmt.Println("dial ok:", conn.RemoteAddr())
	} else {
		fmt.Println("dial:", err)
	}
}
