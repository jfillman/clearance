// Copyright (c) 2016 Sergey Kamardin. Licensed under the MIT License (the LICENSE file in this directory).
//
// Vendored from github.com/gobwas/glob v1.0.0 (the matcher Argo CD 3.6 links), with only the import paths rewritten to
// this package's path. It is a copy, not a module dependency: v0.2.3, which the rest of this repository links, has the
// same module path, so both cannot be dependencies. See the NOTICE file and docs/install-argocd-plugin.md.

package debug

// Tree renders the matcher tree of a compiled *glob.Pattern.
//
// It is set by package glob at init time: the pattern internals are
// unexported, and this keeps them so while letting the in-module tooling
// (cmd/globtest -v) print them. The format is not stable.
var Tree func(pattern any) string
