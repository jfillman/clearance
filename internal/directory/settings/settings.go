// Package settings reads the group directory's settings from the environment, the same way for the core and the api
// (SEP-3, docs/directory.md): CLEARANCE_DIRECTORY_KIND names the kind, backstage or file, and the backstage kind's
// settings have neutral names, CLEARANCE_DIRECTORY_URL, _TOKEN_FILE and _TOKEN_AUDIENCE. The old names BACKSTAGE_URL and
// BACKSTAGE_TOKEN_FILE are deprecated aliases (D-backstage-env, docs/deprecations.md): the new name wins when both are
// set, and with only the old names set the directory is the one they always named.
package settings

import (
	"errors"
	"fmt"
	"net/url"

	"github.com/jfillman/clearance/internal/directory/backstage"
)

// The kinds of group directory.
const (
	KindBackstage = "backstage"
	KindFile      = "file"
)

// DeprecatedEnv is the deprecation id of BACKSTAGE_URL and BACKSTAGE_TOKEN_FILE.
const DeprecatedEnv = "D-backstage-env"

// The variables, new and old.
const (
	EnvKind          = "CLEARANCE_DIRECTORY_KIND"
	EnvURL           = "CLEARANCE_DIRECTORY_URL"
	EnvTokenFile     = "CLEARANCE_DIRECTORY_TOKEN_FILE"
	EnvTokenAudience = "CLEARANCE_DIRECTORY_TOKEN_AUDIENCE"
	EnvFile          = "CLEARANCE_DIRECTORY_FILE"
	OldEnvURL        = "BACKSTAGE_URL"
	OldEnvTokenFile  = "BACKSTAGE_TOKEN_FILE"
)

// Settings is the group directory's configuration.
type Settings struct {
	// Kind is KindBackstage, KindFile or "" (no directory). CLEARANCE_DIRECTORY_KIND when set, else taken from the
	// settings that are set.
	Kind string
	// URL is the Backstage catalog's base URL (CLEARANCE_DIRECTORY_URL, alias BACKSTAGE_URL); "" unless Kind is backstage.
	URL string
	// URLVar is the variable URL came from, for messages ("" with no URL).
	URLVar string
	// TokenFile is the bearer token file, re-read on every call (CLEARANCE_DIRECTORY_TOKEN_FILE, alias
	// BACKSTAGE_TOKEN_FILE; default backstage.DefaultTokenFile).
	TokenFile string
	// TokenAudience is the audience the token was issued for (CLEARANCE_DIRECTORY_TOKEN_AUDIENCE): reported, not checked.
	TokenAudience string
	// File is the directory file (CLEARANCE_DIRECTORY_FILE); "" unless Kind is file. It is not read here.
	File string
	// Deprecated is the deprecation ids of the old names that are set; the caller reports each once at start.
	Deprecated []string
}

// FromEnv reads Settings. getenv returns "" for an unset variable.
func FromEnv(getenv func(string) string) (Settings, error) {
	s := Settings{TokenAudience: getenv(EnvTokenAudience), File: getenv(EnvFile)}
	oldURL, oldToken := getenv(OldEnvURL), getenv(OldEnvTokenFile)
	if oldURL != "" || oldToken != "" {
		s.Deprecated = []string{DeprecatedEnv}
	}
	if s.URL = getenv(EnvURL); s.URL != "" {
		s.URLVar = EnvURL
	} else if oldURL != "" {
		s.URL, s.URLVar = oldURL, OldEnvURL
	}
	s.TokenFile = getenv(EnvTokenFile)
	if s.TokenFile == "" {
		s.TokenFile = oldToken
	}
	if s.TokenFile == "" {
		s.TokenFile = backstage.DefaultTokenFile
	}
	if s.URL != "" {
		u, err := url.Parse(s.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
			u.RawQuery != "" || u.Fragment != "" {
			return s, fmt.Errorf("%s must be an http(s) URL with a host and no credentials, query or fragment", s.URLVar)
		}
	}
	if s.File != "" && s.URL != "" {
		return s, fmt.Errorf("%s and %s are both set: name one group directory", EnvFile, s.URLVar)
	}
	switch kind := getenv(EnvKind); kind {
	case "":
		if s.URL != "" {
			s.Kind = KindBackstage
		} else if s.File != "" {
			s.Kind = KindFile
		}
	case KindBackstage:
		if s.URL == "" {
			return s, errors.New(EnvKind + " is backstage: set " + EnvURL)
		}
		s.Kind = kind
	case KindFile:
		if s.File == "" {
			return s, errors.New(EnvKind + " is file: set " + EnvFile)
		}
		s.Kind = kind
	default:
		return s, fmt.Errorf("%s is %q: backstage, file or empty", EnvKind, kind)
	}
	return s, nil
}
