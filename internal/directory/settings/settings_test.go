package settings

import (
	"reflect"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/directory/backstage"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// The four cases SEP-3 names: new names only, old names only, both (the new wins), neither.
func TestAliases(t *testing.T) {
	cases := map[string]struct {
		env  map[string]string
		want Settings
	}{
		"new only": {
			map[string]string{EnvURL: "https://catalog.example.com", EnvTokenFile: "/t/new", EnvTokenAudience: "aud"},
			Settings{Kind: KindBackstage, URL: "https://catalog.example.com", URLVar: EnvURL, TokenFile: "/t/new", TokenAudience: "aud"},
		},
		"old only": {
			map[string]string{OldEnvURL: "https://catalog.example.com", OldEnvTokenFile: "/t/old"},
			Settings{Kind: KindBackstage, URL: "https://catalog.example.com", URLVar: OldEnvURL, TokenFile: "/t/old",
				Deprecated: []string{DeprecatedEnv}},
		},
		"both, the new wins": {
			map[string]string{EnvURL: "https://new.example.com", EnvTokenFile: "/t/new",
				OldEnvURL: "https://old.example.com", OldEnvTokenFile: "/t/old"},
			Settings{Kind: KindBackstage, URL: "https://new.example.com", URLVar: EnvURL, TokenFile: "/t/new",
				Deprecated: []string{DeprecatedEnv}},
		},
		"neither": {nil, Settings{TokenFile: backstage.DefaultTokenFile}},
		"old url, default token": {
			map[string]string{OldEnvURL: "http://catalog.example.com:7007"},
			Settings{Kind: KindBackstage, URL: "http://catalog.example.com:7007", URLVar: OldEnvURL,
				TokenFile: backstage.DefaultTokenFile, Deprecated: []string{DeprecatedEnv}},
		},
		"new url, old token file": {
			map[string]string{EnvURL: "https://catalog.example.com", OldEnvTokenFile: "/t/old"},
			Settings{Kind: KindBackstage, URL: "https://catalog.example.com", URLVar: EnvURL, TokenFile: "/t/old",
				Deprecated: []string{DeprecatedEnv}},
		},
		"file": {map[string]string{EnvFile: "/d.yaml"}, Settings{Kind: KindFile, File: "/d.yaml", TokenFile: backstage.DefaultTokenFile}},
		"kind backstage": {
			map[string]string{EnvKind: "backstage", EnvURL: "https://catalog.example.com"},
			Settings{Kind: KindBackstage, URL: "https://catalog.example.com", URLVar: EnvURL, TokenFile: backstage.DefaultTokenFile},
		},
		"kind file": {
			map[string]string{EnvKind: "file", EnvFile: "/d.yaml"},
			Settings{Kind: KindFile, File: "/d.yaml", TokenFile: backstage.DefaultTokenFile},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := FromEnv(env(c.env))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got  %+v\nwant %+v", got, c.want)
			}
		})
	}
}

func TestRefused(t *testing.T) {
	cases := map[string]struct {
		env  map[string]string
		want string
	}{
		"bad new url":       {map[string]string{EnvURL: "ftp://x"}, EnvURL + " must be"},
		"bad old url":       {map[string]string{OldEnvURL: "http://u:p@x"}, OldEnvURL + " must be"},
		"bad new beats old": {map[string]string{EnvURL: "x", OldEnvURL: "http://ok.example.com"}, EnvURL + " must be"},
		"file and old url": {map[string]string{EnvFile: "/d.yaml", OldEnvURL: "http://b.example.com"},
			"CLEARANCE_DIRECTORY_FILE and BACKSTAGE_URL are both set: name one group directory"},
		"file and new url": {map[string]string{EnvFile: "/d.yaml", EnvURL: "http://b.example.com"},
			"CLEARANCE_DIRECTORY_FILE and CLEARANCE_DIRECTORY_URL are both set"},
		"kind backstage, no url": {map[string]string{EnvKind: "backstage", EnvFile: "/d.yaml"}, "is backstage"},
		"kind file, no file":     {map[string]string{EnvKind: "file", EnvURL: "http://b.example.com"}, "is file"},
		"kind unknown":           {map[string]string{EnvKind: "ldap"}, `"ldap"`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := FromEnv(env(c.env)); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
		})
	}
}
