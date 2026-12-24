// Command clearance-verify is the offline evidence-packet verifier on its own: `go install
// clearancehq.dev/clearance/cmd/clearance-verify@latest`. It is `clearance verify` without the rest of Clearance,
// and links nothing of the core or its database.
package main

import (
	"os"

	"clearancehq.dev/clearance/internal/verify"
)

func main() { os.Exit(verify.Main(os.Args[1:], os.Stdout, os.Stderr)) }
