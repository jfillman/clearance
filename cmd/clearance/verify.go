package main

import (
	"context"
	"io"

	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/verify"
)

func init() {
	cli.Register(cli.Command{Name: "verify", Summary: "check an evidence packet offline: records, proofs, checkpoint, witnesses, attestations (also installable alone as clearance-verify); with --stream <id> --dsn <dsn>, a mirrored stream held by a receiver",
		Run: func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
			if hasStreamFlag(args) { // a mirrored stream on a database (C-25); the standalone clearance-verify has no database
				return verifyStreamMain(ctx, args, stdout, stderr)
			}
			return verify.Main(args, stdout, stderr)
		}})
}
