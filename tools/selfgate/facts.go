package main

// The facts about a pull request, as GitHub's API returned them (collect.sh saves one file per call). Everything
// in them is untrusted text: a title, a login, a commit message, a file name are chosen by whoever opened the pull
// request. This file only parses; nothing here runs, builds or checks out what the pull request contains.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type user struct {
	Login string `json:"login"`
	Type  string `json:"type"`
}

type prDoc struct {
	Number       int  `json:"number"`
	ChangedFiles int  `json:"changed_files"`
	Commits      int  `json:"commits"`
	User         user `json:"user"`
	Head         struct {
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		SHA string `json:"sha"`
		Ref string `json:"ref"`
	} `json:"base"`
}

type fileDoc struct {
	Filename         string `json:"filename"`
	PreviousFilename string `json:"previous_filename"`
	SHA              string `json:"sha"`
	Status           string `json:"status"`
	Additions        int64  `json:"additions"`
	Deletions        int64  `json:"deletions"`
}

type commitDoc struct {
	SHA    string `json:"sha"`
	Commit struct {
		Message string `json:"message"`
	} `json:"commit"`
}

type reviewDoc struct {
	User  user   `json:"user"`
	State string `json:"state"`
}

type checkRunDoc struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	App        struct {
		Slug string `json:"slug"`
	} `json:"app"`
}

// facts is everything the request is built from.
type facts struct {
	PR      prDoc
	Files   []fileDoc
	Commits []commitDoc
	Reviews []reviewDoc
	Checks  []checkRunDoc
}

// readPages decodes a file `gh api --paginate --slurp` wrote: an array of pages. A file that is one object is one page.
func readPages(path string, add func(page json.RawMessage) error) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return fmt.Errorf("%s is empty", filepath.Base(path))
	}
	if raw[0] != '[' {
		return add(raw)
	}
	var top []json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	for _, t := range top {
		if err := add(t); err != nil {
			return err
		}
	}
	return nil
}

// readList reads a paginated list endpoint's file into []T. A page is an array; a bare item (a file that is one
// flat array) is taken as a page of one.
func readList[T any](path string) ([]T, error) {
	var out []T
	err := readPages(path, func(page json.RawMessage) error {
		if t := bytes.TrimSpace(page); len(t) > 0 && t[0] == '{' {
			var x T
			if err := json.Unmarshal(t, &x); err != nil {
				return fmt.Errorf("%s: %w", filepath.Base(path), err)
			}
			out = append(out, x)
			return nil
		}
		var xs []T
		if err := json.Unmarshal(page, &xs); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		out = append(out, xs...)
		return nil
	})
	return out, err
}

// loadFacts reads dir's pr.json, files.json, commits.json, reviews.json and checks.json.
func loadFacts(dir string) (*facts, error) {
	f := &facts{}
	raw, err := os.ReadFile(filepath.Join(dir, "pr.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &f.PR); err != nil {
		return nil, fmt.Errorf("pr.json: %w", err)
	}
	if f.Files, err = readList[fileDoc](filepath.Join(dir, "files.json")); err != nil {
		return nil, err
	}
	if f.Commits, err = readList[commitDoc](filepath.Join(dir, "commits.json")); err != nil {
		return nil, err
	}
	if f.Reviews, err = readList[reviewDoc](filepath.Join(dir, "reviews.json")); err != nil {
		return nil, err
	}
	err = readPages(filepath.Join(dir, "checks.json"), func(page json.RawMessage) error {
		var p struct {
			CheckRuns []checkRunDoc `json:"check_runs"`
		}
		if err := json.Unmarshal(page, &p); err != nil {
			return fmt.Errorf("checks.json: %w", err)
		}
		f.Checks = append(f.Checks, p.CheckRuns...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return f, nil
}
