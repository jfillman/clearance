// Command db-migration-scan is the describe command of the Flyway gate's gate.yaml, and its apply command. As describe it
// copies the checked migrations to -checked (what the gate binds), runs `flyway info -outputType=json` there, reads the
// SQL of every pending migration and prints the statements as JSON, one entry per statement with its kind and what it
// does. Only the statements are printed: the connection details Flyway reports (its url, its user) never leave this
// command. With -apply it runs `flyway migrate` on that copy, and on nothing else.
//
//	db-migration-scan [-flyway flyway] [-dir migrations] [-checked checked]
//	db-migration-scan -apply [-flyway flyway] [-checked checked]
//	db-migration-scan -info flyway-info.json [-dir migrations]    # an `info` output you already have: no Flyway, no database
//
// Flyway takes its connection from FLYWAY_URL, FLYWAY_USER and FLYWAY_PASSWORD and nothing else: callbacks, placeholders,
// configuration files and other FLYWAY_* variables are refused (package scan).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/jfillman/clearance/examples/gates/db-migration/internal/scan"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fs := flag.NewFlagSet("db-migration-scan", flag.ContinueOnError)
	flyway := fs.String("flyway", "flyway", "the Flyway command")
	dir := fs.String("dir", "migrations", "the directory of the migrations' SQL files")
	checked := fs.String("checked", "checked", "the gate's own directory for the copy of the migrations that is bound and applied")
	apply := fs.Bool("apply", false, "run `flyway migrate` on the -checked copy")
	info := fs.String("info", "", "read this `flyway info -outputType=json` output instead of running Flyway")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	var out *scan.Output
	var err error
	if *apply {
		if err := scan.Migrate(ctx, nil, *flyway, *checked); err != nil {
			fmt.Fprintln(os.Stderr, "db-migration-scan:", err)
			os.Exit(1)
		}
		return
	}
	if *info != "" {
		var raw []byte
		if raw, err = os.ReadFile(*info); err == nil {
			out, err = scan.Pending(raw, *dir)
		}
	} else {
		out, err = scan.Describe(ctx, nil, *flyway, *dir, *checked)
	}
	if err == nil {
		err = out.Write(os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "db-migration-scan:", err)
		os.Exit(1)
	}
}
