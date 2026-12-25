package canon

import (
	"bytes"
	"strings"
	"testing"
)

// Recode gives Canonical(Parse(data)), or fails when that does, wherever it takes the value apart.
func TestRecodeIsCanonicalOfParse(t *testing.T) {
	deep := func(n int) string { return strings.Repeat(`[`, n) + strings.Repeat(`]`, n) }
	for _, in := range []string{
		`null`, `true`, ` 12 `, `-0`, `1.50`, `1e400`, `"a\u00e9\n<&>\u2028"`, `""`, `{}`, `[]`, ` { } `, `[ ]`,
		`{"b":1,"a":[1,2,{"z":null,"y":"\"]}"}],"":{}}`, `{"a":1,"b":2,"a":3}`, `{"a":{"a":1},"a":{"b":[]}}`,
		"{ \"k\\\\\" : [ 1 , \"}\" ] ,\n\t\"\\u0041\" : 1e-7 }", `[[[]],[{"é":"\ud83d\ude00"}]]`,
		`{"long":"` + strings.Repeat("x", 100) + `","l":[` + strings.Repeat(`{"q":1,"p":2.0},`, 50) + `0]}`,
		deep(MaxDepth), deep(MaxDepth + 1), deep(MaxDepth + 2),
		``, ` `, `{`, `[1,]`, `[1 2]`, `{"a"}`, `{"a":}`, `{"a":1,}`, `{a:1}`, `[1}`, `{"a":1]`, `1 2`, `]`, `[}`, `"a`, `"a\`, `[tru]`, `[01]`,
		`["\ud800"]`, `{"\ud800":1}`, "[\"\xff\"]", "[\"\x01\"]", `[,1]`, `[1,,2]`, `{"a":1 "b":2}`, `nul`, `[1]]`, `{"a":[1}]`,
		// A key given twice, at the top, below another key, in a list, and inside a value that is itself dropped.
		`{"a":[{""}],"a":1}`, `{"x":{"a":[tru],"a":1}}`, `[{"a":{"b":01},"a":1}]`, `{"a":{"b":[1,],"b":2},"a":3}`, `{"a":["\ud800"],"a":1}`,
		`{"a":` + deep(MaxDepth+1) + `,"a":1}`, `{"a":{"b":[1],"b":2},"a":{"c":[3],"c":[4]}}`,
	} {
		var want []byte
		v, wantErr := Parse([]byte(in))
		if wantErr == nil {
			want, wantErr = Canonical(v)
		}
		for _, whole := range []int{0, 1, 5, 40, recodeWhole} {
			var b bytes.Buffer
			err := recodeAll(&b, []byte(in), whole)
			if (err != nil) != (wantErr != nil) {
				t.Errorf("%.60q in parts of %d: %v, whole: %v", in, whole, err, wantErr)
				continue
			}
			if err == nil && !bytes.Equal(b.Bytes(), want) {
				t.Errorf("%.60q in parts of %d: %.200s, want %.200s", in, whole, b.Bytes(), want)
			}
		}
	}
}

func FuzzRecode(f *testing.F) {
	f.Add([]byte(`{"b":[1,{"c":"\u00e9"}],"a":{}}`), 3)
	f.Add([]byte(`{"":[{""}],"":{}}`), 9) // a value that is not JSON, under a key given again
	f.Fuzz(func(t *testing.T, in []byte, whole int) {
		v, wantErr := Parse(in)
		var want []byte
		if wantErr == nil {
			want, wantErr = Canonical(v)
		}
		var b bytes.Buffer
		err := recodeAll(&b, in, max(0, whole))
		if (err != nil) != (wantErr != nil) || err == nil && !bytes.Equal(b.Bytes(), want) {
			t.Fatalf("%q in parts of %d: %q %v, want %q %v", in, whole, b.Bytes(), err, want, wantErr)
		}
	})
}
