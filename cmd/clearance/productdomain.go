package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/product"
	"github.com/jfillman/clearance/providers/argocd/crd"
)

// `clearance product-domain` (N-7, docs/product-domain.md): the names a product domain gives, and the gate's cluster
// objects under it, for an installer to render beside its legacy ones.
func init() {
	cli.Register(cli.Command{Name: "product-domain", Summary: "the product domain's names (N-7), and the gate's CRD and admission policies under it: names|crd|policy --domain D [--step N] [--policy FILE]", Run: productDomain})
}

func productDomain(_ context.Context, args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintln(stderr, "usage: clearance product-domain names|crd|policy --domain D [--step 1|2|3] [--policy FILE]")
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	what := args[0]
	fs := flag.NewFlagSet("product-domain "+what, flag.ContinueOnError)
	fs.SetOutput(stderr)
	domain := fs.String("domain", os.Getenv(product.EnvDomain), "the product domain (default $"+product.EnvDomain+")")
	step := fs.String("step", os.Getenv(product.EnvStep), "the migration step, 1, 2 or 3 (default 1)")
	policy := fs.String("policy", "", "policy: the installer's rendered legacy admission policy file (default: the shipped providers/argocd/crd/admission.yaml)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	m, err := product.NewMigration(*domain, *step)
	if err != nil {
		fmt.Fprintln(stderr, "product-domain:", err)
		return 2
	}
	switch what {
	case "names":
		n := m.Names
		out := map[string]any{"domain": n.Domain, "legacy": n.Legacy(), "group": n.Group(), "grantCRD": n.CRD("clearancegrants"),
			"keyPrefix": n.Key(""), "predicateType": n.PredicateType(), "kindPrefix": n.KindPrefix(),
			"acceptedPredicateTypes": product.AcceptedPredicateTypes(n), "step": int(m.Step)}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	case "crd":
		_, _ = stdout.Write(crd.CRD(m.Names))
		return 0
	case "policy":
		src := crd.LegacyPolicy
		if *policy != "" {
			if src, err = os.ReadFile(*policy); err != nil {
				fmt.Fprintln(stderr, "product-domain:", err)
				return 1
			}
		}
		out, err := crd.Policy(src, m.Names, m.Step)
		if err != nil {
			fmt.Fprintln(stderr, "product-domain:", err)
			return 1
		}
		_, _ = stdout.Write(out)
		return 0
	}
	return usage()
}
