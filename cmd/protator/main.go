// Command protator is the process entrypoint. The service wiring lives in
// internal/app so this directory contains only the executable stub.
package main

import "github.com/hzcht/protator/internal/app"

func main() {
	app.Run()
}
