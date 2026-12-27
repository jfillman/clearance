// Command goclient calls every route method of the Go client it is built with and answers with the cases of
// tools/clientcompat/answers.py. tools/clientcompat/run.sh builds it in the source tree of a release, so the client is that
// release's. It names no route method: it takes them from the type, so it builds with any release's client.
//
//	goclient cases.json
//
// It prints what failed, and exits non-zero when something did.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jfillman/clearance/client"
)

type apiCase struct {
	Op, Method, Path string
	Answer, Known    json.RawMessage
	Added            []string
	route            *regexp.Regexp
}

// leftOut is what a method answers less than its route, on purpose: RegisterChangeWithToken has the rest.
var leftOut = map[string][]string{"RegisterChange": {"token", "render"}}

var pathParam = regexp.MustCompile(`\\\{[^/]*?\\\}`)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: goclient cases.json")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	report, ok := try(raw)
	fmt.Print(report)
	if !ok {
		os.Exit(1)
	}
}

func try(raw []byte) (string, bool) {
	var doc struct {
		Current, Released string
		Cases             []apiCase
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err.Error() + "\n", false
	}
	for i, c := range doc.Cases {
		doc.Cases[i].route = regexp.MustCompile("^" + pathParam.ReplaceAllString(regexp.QuoteMeta(c.Path), "[^/]+") + "$")
	}
	var hit *apiCase // one call at a time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = nil
		for i := range doc.Cases {
			c := &doc.Cases[i]
			if c.Method == r.Method && c.route.MatchString(r.URL.Path) &&
				(hit == nil || strings.Count(c.Path, "{") < strings.Count(hit.Path, "{")) {
				hit = c
			}
		}
		if hit == nil {
			http.Error(w, `{"error": "no such route in the contract"}`, http.StatusNotFound)
			return
		}
		_, _ = w.Write(hit.Answer)
	}))
	defer srv.Close()

	var out strings.Builder
	calls, refused, failed := 0, 0, 0
	ctxType := reflect.TypeOf((*context.Context)(nil)).Elem()
	typ := reflect.TypeOf(&client.Client{})
	for i := range typ.NumMethod() {
		m := typ.Method(i)
		if m.Type.NumIn() < 2 || m.Type.In(1) != ctxType {
			continue // not a route
		}
		for _, strict := range []bool{false, true} {
			mode := "default"
			if strict {
				mode = "strict"
			}
			fail := func(format string, args ...any) {
				failed++
				fmt.Fprintf(&out, "FAIL Go client: %s (%s mode): %s\n", m.Name, mode, fmt.Sprintf(format, args...))
			}
			calls++
			c, err := client.New(client.Options{BaseURL: srv.URL, Provider: "p", Token: client.StaticToken("t"),
				StrictResponses: strict})
			if err != nil {
				fail("%v", err)
				continue
			}
			hit = nil
			got, err := call(reflect.ValueOf(c).Method(i))
			switch {
			case hit == nil:
				fail("it did not reach a route of the contract: %v", err)
			case strict && len(hit.Added) > 0:
				refused++
				if !errors.Is(err, client.ErrBadResponse) || !names(err, hit.Added) {
					fail("want a refusal that names one of %v, got %v", hit.Added, err)
				}
			case err != nil:
				fail("%v", err)
			default:
				want := decoded(hit.Known)
				if o, isObject := want.(map[string]any); isObject {
					for _, f := range leftOut[m.Name] {
						delete(o, f)
					}
				}
				b, err := json.Marshal(got)
				if err != nil {
					fail("%v", err)
				} else if where := missing(want, decoded(b), ""); where != "" {
					fail("%s", where)
				}
			}
		}
	}
	fmt.Fprintf(&out, "Go client, contract %s against %s: %d calls, %d refused as strict mode should, %d failed\n",
		doc.Released, doc.Current, calls, refused, failed)
	return out.String(), failed == 0 && calls >= 20
}

// call gives the method a context and one value for each other parameter: an "x", an empty request, the time now.
func call(m reflect.Value) (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	in := []reflect.Value{reflect.ValueOf(ctx)}
	for i := 1; i < m.Type().NumIn(); i++ {
		t := m.Type().In(i)
		switch {
		case t.Kind() == reflect.String:
			in = append(in, reflect.ValueOf("x").Convert(t))
		case t == reflect.TypeOf(time.Time{}):
			in = append(in, reflect.ValueOf(time.Now()))
		case t.Kind() == reflect.Pointer:
			in = append(in, reflect.New(t.Elem()))
		default:
			in = append(in, reflect.Zero(t))
		}
	}
	res := m.Call(in)
	err, _ := res[len(res)-1].Interface().(error)
	return res[0].Interface(), err
}

// names says whether err names one of fields, in quotes as the client writes it: the bare word can be part of the operation's.
func names(err error, fields []string) bool {
	for _, f := range fields {
		if strings.Contains(err.Error(), strconv.Quote(f)) {
			return true
		}
	}
	return false
}

func decoded(raw []byte) (v any) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return err.Error()
	}
	return v
}

// missing says where got does not hold what want has; "" when it holds all of it.
func missing(want, got any, path string) string {
	switch w := want.(type) {
	case map[string]any:
		if g, ok := got.(map[string]any); ok {
			for k, v := range w {
				gv, ok := g[k]
				if !ok {
					return path + "." + k + " is not there"
				}
				if where := missing(v, gv, path+"."+k); where != "" {
					return where
				}
			}
			return ""
		}
	case []any:
		if g, ok := got.([]any); ok && len(g) == len(w) {
			for i := range w {
				if where := missing(w[i], g[i], fmt.Sprintf("%s[%d]", path, i)); where != "" {
					return where
				}
			}
			return ""
		}
	}
	if reflect.DeepEqual(want, got) {
		return ""
	}
	return fmt.Sprintf("%s is %v, not %v", path, got, want)
}
