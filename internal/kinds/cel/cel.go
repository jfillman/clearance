// Package cel is the CEL library of clearance.kind/v1 rules (SDK-9): the environment a kind's itemRules,
// changeRules and consistency checks compile in, and the five functions they may call beyond CEL's own.
//
//	glob(s string, patterns list(string)) bool    s matches any pattern, fnmatch (the matcher of internal/pycompat.MatchAny)
//	diffPointers(before, after dyn) list(string)  the JSON pointers at which two values differ, sorted
//	allUnder(pointers, prefixes list(string)) bool  every pointer is a prefix or lies under one (true for none: see below)
//	sha256(b bytes | s string) string             the bare lowercase hex digest, the form a description's hashes take
//	redact(v dyn, keep list(string)) dyn          v with every scalar not at or under a keep pointer replaced by "(redacted)"
//
// Two variables are declared: item (the item a rule tiers: type, id, op, fields, attrs, hash) and change (the whole
// description: subject, target, items, source, describedBy), both as JSON objects. A rule is a boolean expression.
//
// No function turns bad input into a boolean: an argument of the wrong shape, or over a bound (MaxNodes, MaxPointers,
// MaxPrefixes), is an error value, so the rule fails to evaluate and the evaluator raises it to tier 3. (A false would
// let "!glob(...)" be true and clear a change.) allUnder of no pointers is true, as CEL's [].all() is: guard it with
// size(p) > 0 when "no change" must not count. Each has a cost estimate and a
// runtime cost, so cel-go's cost limit applies; the program's limit is MaxCost, and an expression over it fails to
// evaluate (the evaluator in internal/kinds raises that rule's tier to 3, never lowers it).
//
// The library holds no state and reads nothing outside its arguments: no clock, file, network or environment.
package cel

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"

	gocel "github.com/google/cel-go/cel"
	"github.com/google/cel-go/checker"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"
	"github.com/google/cel-go/interpreter"

	"github.com/jfillman/clearance/internal/pycompat"
)

// MaxCost is the cost limit of one expression's evaluation, in cel-go's cost units (one per node, and the library's
// own estimates for its functions). It is far above any rule over a description within describe's limits and far
// below what would hold a decision up.
const MaxCost uint64 = 1_000_000

// Bounds on what one library call takes in, checked before any work: the cost limit is charged after a call returns, so
// it cannot stop a call that is itself large. A value over a bound is an error, which the evaluator turns into tier 3.
const (
	// MaxNodes bounds the values (scalars, list elements, map members) in one JSON argument.
	MaxNodes = 100_000
	// MaxPointers bounds a pointer list argument of diffPointers' result consumers (allUnder's pointers).
	MaxPointers = 10_000
	// MaxPrefixes bounds allUnder's prefixes and redact's keep pointers.
	MaxPrefixes = 256
)

// Redacted is what redact puts where a scalar was. It is the Terraform gate's redaction marker.
const Redacted = "(redacted)"

// Overload ids.
const (
	oGlob       = "clearance_glob_string_list"
	oDiff       = "clearance_diffPointers_dyn_dyn"
	oAllUnder   = "clearance_allUnder_list_list"
	oSHA256Str  = "clearance_sha256_string"
	oSHA256Byte = "clearance_sha256_bytes"
	oRedact     = "clearance_redact_dyn_list"
)

// Env is the environment a kind's rules compile in.
func Env() (*gocel.Env, error) {
	return gocel.NewEnv(
		gocel.Variable("item", gocel.MapType(gocel.StringType, gocel.DynType)),
		gocel.Variable("change", gocel.MapType(gocel.StringType, gocel.DynType)),
		gocel.Lib(library{}),
	)
}

// Library is the five functions as a cel-go library, for an environment that declares its own variables: the CLI
// gate's configuration (clearance.gate/v1) maps a command's output with them (internal/gate/generic).
func Library() gocel.EnvOption { return gocel.Lib(library{}) }

// Program is a checked expression ready to run, bounded by MaxCost.
func Program(env *gocel.Env, ast *gocel.Ast) (gocel.Program, error) {
	return env.Program(ast, gocel.CostLimit(MaxCost))
}

type library struct{}

func (library) LibraryName() string { return "clearance.kind.cel" }

func (library) CompileOptions() []gocel.EnvOption {
	strs := gocel.ListType(gocel.StringType)
	return []gocel.EnvOption{
		gocel.Function("glob",
			gocel.Overload(oGlob, []*gocel.Type{gocel.StringType, strs}, gocel.BoolType,
				gocel.BinaryBinding(func(s, pats ref.Val) ref.Val {
					name, ok := s.(types.String)
					list, ok2 := stringList(pats, MaxPointers)
					if !ok || !ok2 {
						// An error, never false: !glob(...) must not become true on a bad list and clear a rule.
						return types.NewErr("glob: a string and a list of at most %d string patterns", MaxPointers)
					}
					return types.Bool(pycompat.MatchAny(string(name), list))
				}))),
		gocel.Function("diffPointers",
			gocel.Overload(oDiff, []*gocel.Type{gocel.DynType, gocel.DynType}, strs,
				gocel.BinaryBinding(func(a, b ref.Val) ref.Val {
					budget := MaxNodes
					x, err1 := toNative(a, 0, &budget)
					y, err2 := toNative(b, 0, &budget)
					if err1 != nil {
						return types.NewErr("diffPointers: before: %v", err1)
					}
					if err2 != nil {
						return types.NewErr("diffPointers: after: %v", err2)
					}
					return types.DefaultTypeAdapter.NativeToValue(DiffPointers(x, y))
				}))),
		gocel.Function("allUnder",
			gocel.Overload(oAllUnder, []*gocel.Type{strs, strs}, gocel.BoolType,
				gocel.BinaryBinding(func(ps, prefixes ref.Val) ref.Val {
					p, ok := stringList(ps, MaxPointers)
					q, ok2 := stringList(prefixes, MaxPrefixes)
					if !ok || !ok2 {
						return types.NewErr("allUnder: two lists of strings, at most %d pointers and %d prefixes", MaxPointers, MaxPrefixes)
					}
					return types.Bool(AllUnder(p, q))
				}))),
		gocel.Function("sha256",
			gocel.Overload(oSHA256Str, []*gocel.Type{gocel.StringType}, gocel.StringType,
				gocel.UnaryBinding(func(v ref.Val) ref.Val {
					str, ok := v.(types.String)
					if !ok {
						return types.NewErr("sha256: a string or bytes")
					}
					return types.String(SHA256([]byte(str)))
				})),
			gocel.Overload(oSHA256Byte, []*gocel.Type{gocel.BytesType}, gocel.StringType,
				gocel.UnaryBinding(func(v ref.Val) ref.Val {
					b, ok := v.(types.Bytes)
					if !ok {
						return types.NewErr("sha256: a string or bytes")
					}
					return types.String(SHA256([]byte(b)))
				}))),
		gocel.Function("redact",
			gocel.Overload(oRedact, []*gocel.Type{gocel.DynType, strs}, gocel.DynType,
				gocel.BinaryBinding(func(v, keep ref.Val) ref.Val {
					budget := MaxNodes
					x, err := toNative(v, 0, &budget)
					k, ok := stringList(keep, MaxPrefixes)
					if err != nil {
						return types.NewErr("redact: %v", err)
					}
					if !ok {
						return types.NewErr("redact: keep is a list of at most %d pointers", MaxPrefixes)
					}
					return types.DefaultTypeAdapter.NativeToValue(Redact(x, k))
				}))),
		gocel.CostEstimatorOptions(
			checker.OverloadCostEstimate(oGlob, estimate(2)),
			checker.OverloadCostEstimate(oDiff, estimate(4)),
			checker.OverloadCostEstimate(oAllUnder, estimate(2)),
			checker.OverloadCostEstimate(oSHA256Str, estimate(1)),
			checker.OverloadCostEstimate(oSHA256Byte, estimate(1)),
			checker.OverloadCostEstimate(oRedact, estimate(4)),
		),
	}
}

func (library) ProgramOptions() []gocel.ProgramOption {
	return []gocel.ProgramOption{
		gocel.CostTrackerOptions(
			interpreter.OverloadCostTracker(oGlob, track(2)),
			interpreter.OverloadCostTracker(oDiff, track(4)),
			interpreter.OverloadCostTracker(oAllUnder, track(2)),
			interpreter.OverloadCostTracker(oSHA256Str, track(1)),
			interpreter.OverloadCostTracker(oSHA256Byte, track(1)),
			interpreter.OverloadCostTracker(oRedact, track(4)),
		),
	}
}

// estimate is a call's static cost: factor per unit of its arguments' size (a string's bytes, a list's or map's
// members, recursively as far as the expression says), when the sizes are known; unknown otherwise.
func estimate(factor float64) checker.FunctionEstimator {
	return func(_ checker.CostEstimator, _ *checker.AstNode, args []checker.AstNode) *checker.CallEstimate {
		total := checker.FixedSizeEstimate(1)
		for _, a := range args {
			sz := a.ComputedSize()
			if sz == nil {
				return &checker.CallEstimate{CostEstimate: checker.UnknownCostEstimate()}
			}
			total = total.Add(*sz)
		}
		return &checker.CallEstimate{CostEstimate: total.MultiplyByCostFactor(factor)}
	}
}

// track is a call's runtime cost: one, plus factor per unit of its arguments' weight (see weight).
func track(factor uint64) interpreter.FunctionTracker {
	return func(args []ref.Val, _ ref.Val) *uint64 {
		var w uint64 = 1
		for _, a := range args {
			w += weight(a, 0)
		}
		c := w * factor
		if w != 0 && c/w != factor {
			c = math.MaxUint64
		}
		return &c
	}
}

// weight is a value's size: a scalar is one, a string or bytes its length, a list or map one per member plus the
// weight of each, down to maxDepth.
func weight(v ref.Val, depth int) uint64 {
	if depth > maxDepth {
		return 1
	}
	switch x := v.(type) {
	case types.String:
		return 1 + uint64(len(x))
	case types.Bytes:
		return 1 + uint64(len(x))
	case traits.Lister:
		var w uint64 = 1
		for it := x.Iterator(); it.HasNext() == types.True; {
			w += weight(it.Next(), depth+1)
		}
		return w
	case traits.Mapper:
		var w uint64 = 1
		for it := x.Iterator(); it.HasNext() == types.True; {
			k := it.Next()
			w += weight(k, depth+1) + weight(x.Get(k), depth+1)
		}
		return w
	}
	return 1
}

// maxDepth bounds how deep the library follows a value. A description nests far less (an attrs object a few levels).
const maxDepth = 64

func stringList(v ref.Val, max int) ([]string, bool) {
	l, ok := v.(traits.Lister)
	if !ok {
		return nil, false
	}
	if n, isInt := l.Size().(types.Int); !isInt || int(n) > max {
		return nil, false
	}
	var out []string
	for it := l.Iterator(); it.HasNext() == types.True; {
		s, ok := it.Next().(types.String)
		if !ok {
			return nil, false
		}
		out = append(out, string(s))
	}
	return out, true
}

// toNative is a CEL value as a plain JSON value: nil, bool, int64, float64, string, []any, map[string]any.
func toNative(v ref.Val, depth int, budget *int) (any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("nested deeper than %d", maxDepth)
	}
	if *budget--; *budget < 0 {
		return nil, fmt.Errorf("more than %d values", MaxNodes)
	}
	switch x := v.(type) {
	case types.Null:
		return nil, nil
	case types.Bool:
		return bool(x), nil
	case types.Int:
		return int64(x), nil
	case types.Uint:
		if uint64(x) > math.MaxInt64 {
			return nil, fmt.Errorf("the unsigned integer %d does not fit a JSON integer exactly", uint64(x))
		}
		return int64(x), nil
	case types.Double:
		return float64(x), nil
	case types.String:
		return string(x), nil
	case types.Bytes:
		return string(x), nil
	case traits.Lister:
		if n, ok := x.Size().(types.Int); ok && int(n) > *budget {
			return nil, fmt.Errorf("more than %d values", MaxNodes)
		}
		out := []any{}
		for it := x.Iterator(); it.HasNext() == types.True; {
			e, err := toNative(it.Next(), depth+1, budget)
			if err != nil {
				return nil, err
			}
			out = append(out, e)
		}
		return out, nil
	case traits.Mapper:
		if n, ok := x.Size().(types.Int); ok && int(n) > *budget {
			return nil, fmt.Errorf("more than %d values", MaxNodes)
		}
		out := map[string]any{}
		for it := x.Iterator(); it.HasNext() == types.True; {
			k := it.Next()
			ks, ok := k.(types.String)
			if !ok {
				return nil, fmt.Errorf("a map key that is not a string")
			}
			e, err := toNative(x.Get(k), depth+1, budget)
			if err != nil {
				return nil, err
			}
			out[string(ks)] = e
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s is not a JSON value", v.Type().TypeName())
}

// SHA256 is the bare lowercase hex digest of b: the form a description's roots and hashes take.
func SHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Escape is one member name as a JSON pointer reference token (RFC 6901).
func Escape(s string) string { return strings.NewReplacer("~", "~0", "/", "~1").Replace(s) }

// DiffPointers is the JSON pointers at which before and after differ, sorted, none for equal values. Objects are
// compared member by member (a member on one side only is a pointer to it); lists by position when they have the same
// length, and as one value (the list's own pointer) when they do not; a scalar, or two values of different kinds,
// at their own pointer. Two values that are not both objects or both lists differ at the pointer of the pair, and the
// root pointer is the empty string.
func DiffPointers(before, after any) []string {
	out := []string{}
	diff(before, after, "", &out)
	sort.Strings(out)
	return out
}

func diff(a, b any, at string, out *[]string) {
	switch x := a.(type) {
	case map[string]any:
		if y, ok := b.(map[string]any); ok {
			for k, xv := range x {
				if yv, in := y[k]; in {
					diff(xv, yv, at+"/"+Escape(k), out)
				} else {
					*out = append(*out, at+"/"+Escape(k))
				}
			}
			for k := range y {
				if _, in := x[k]; !in {
					*out = append(*out, at+"/"+Escape(k))
				}
			}
			return
		}
	case []any:
		if y, ok := b.([]any); ok {
			if len(x) != len(y) {
				*out = append(*out, at)
				return
			}
			for i := range x {
				diff(x[i], y[i], fmt.Sprintf("%s/%d", at, i), out)
			}
			return
		}
	default:
		if scalarEqual(a, b) {
			return
		}
	}
	*out = append(*out, at)
}

// scalarEqual compares two JSON scalars; an integer and a float are equal when they are exactly the same number.
func scalarEqual(a, b any) bool {
	switch x := a.(type) {
	case int64:
		switch y := b.(type) {
		case int64:
			return x == y
		case float64:
			return intEqualsFloat(x, y)
		}
		return false
	case float64:
		switch y := b.(type) {
		case float64:
			return x == y
		case int64:
			return intEqualsFloat(y, x)
		}
		return false
	}
	return a == b // nil, bool, string
}

// intEqualsFloat says whether f is exactly the integer n: f is integral, inside int64's range, and converts back to n.
func intEqualsFloat(n int64, f float64) bool {
	if f != math.Trunc(f) || f < -(1<<63) || f >= 1<<63 { // NaN and infinities fail the first test or the range
		return false
	}
	return int64(f) == n
}

// under says whether pointer is prefix itself or lies under it, by whole reference tokens ("/a/b" is under "/a",
// "/ab" is not). The empty prefix is the whole document.
func under(pointer, prefix string) bool {
	return prefix == "" || pointer == prefix || strings.HasPrefix(pointer, prefix+"/")
}

// AllUnder says whether every pointer is at or under some prefix. No pointers: true.
func AllUnder(pointers, prefixes []string) bool {
	for _, p := range pointers {
		ok := false
		for _, q := range prefixes {
			if under(p, q) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// Redact keeps v's structure (every object member and list element) and replaces every scalar, null included, by
// Redacted, except those at or under a pointer in keep, which are kept as they are. It is the redaction the
// Terraform gate applies to a plan before it digests it (internal/tfplan), made a function of the keep pointers.
func Redact(v any, keep []string) any { return redact(v, "", keep) }

func redact(v any, at string, keep []string) any {
	for _, k := range keep {
		if under(at, k) {
			return v
		}
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = redact(e, at+"/"+Escape(k), keep)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = redact(e, fmt.Sprintf("%s/%d", at, i), keep)
		}
		return out
	}
	return Redacted
}
