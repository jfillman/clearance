// Command db-migration-scan is the describe command of the Flyway gate's gate.yaml: it runs `flyway info
// -outputType=json`, reads the SQL of every pending migration and prints the statements as JSON, one entry per
// statement with its kind (table, data, index, role, grant, other) and what it does to it. Only the statements are
// printed: the connection details Flyway reports (its url, its user) never leave this command.
//
//	db-migration-scan [-flyway flyway] [-dir migrations]
//	db-migration-scan -info flyway-info.json [-dir migrations]    # an `info` output you already have: no Flyway, no database
//
// Flyway reads its connection from FLYWAY_URL, FLYWAY_USER, FLYWAY_PASSWORD and FLYWAY_LOCATIONS, as it does anywhere.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/jfillman/clearance/examples/gates/db-migration/scan"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fs := flag.NewFlagSet("db-migration-scan", flag.ContinueOnError)
	flyway := fs.String("flyway", "flyway", "the Flyway command")
	dir := fs.String("dir", "migrations", "the directory of the migrations' SQL files")
	info := fs.String("info", "", "read this `flyway info -outputType=json` output instead of running Flyway")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	var out *scan.Output
	var err error
	if *info != "" {
		var raw []byte
		if raw, err = os.ReadFile(*info); err == nil {
			out, err = scan.Pending(raw, *dir)
		}
	} else {
		out, err = scan.Describe(ctx, nil, *flyway, *dir)
	}
	if err == nil {
		err = out.Write(os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "db-migration-scan:", err)
		os.Exit(1)
	}
}
