package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/jfillman/clearance/internal/argosrc"
)

// ToolsDirEnv names a directory that holds the `helm` and `kustomize` of the Argo CD beside the plugin, so the plugin
// renders with the same versions. Unset (the default), both are the image's own, found on PATH. Set, both come from this
// directory only, for every step: when one is missing there or cannot be started the step fails (CMP-FAULT-TOOL), and
// the image's own is never taken instead, because its render could differ and nobody would see it. git stays the image's.
//
// It is a setting of the sidecar and is read by exactly this name. What Argo CD passes on from an Application has a
// prefix (ARGOCD_ENV_, PARAM_), so an Application cannot set it.
const ToolsDirEnv = "CLEARANCE_CMP_TOOLS_DIR"

// ToolsVersionFile is the file beside the two programs that says which Argo CD they come from: one line, the version as
// Argo CD prints it (v3.5.13, or argocd: v3.5.13+1a2b3c4), at most toolsVersionMax bytes. It is optional for a render: its
// text is part of the pre-render cache's key, and doctor compares it with the argocd-cmp-server that runs.
const (
	ToolsVersionFile = "argocd-version"
	toolsVersionMax  = 256
)

var toolsDir struct {
	sync.Mutex
	dir string
}

// SetToolsDir sets the directory for every later step ("" is the image's own tools).
func SetToolsDir(dir string) {
	toolsDir.Lock()
	defer toolsDir.Unlock()
	toolsDir.dir = dir
}

func currentToolsDir() string {
	toolsDir.Lock()
	defer toolsDir.Unlock()
	return toolsDir.dir
}

// inToolsDir is whether the setting covers this tool.
func inToolsDir(name string) bool { return name == "helm" || name == "kustomize" }

// checkToolsDir refuses a value that can never work: a path that is not absolute (a step runs in a directory of the
// Application's repository), and a directory that holds the token file, which the filesystem sandbox leaves out
// (buildSpec), and which no step may read with the sandbox off either.
func checkToolsDir(dir, token string) error {
	switch {
	case dir == "":
		return nil
	case !filepath.IsAbs(dir):
		return fmt.Errorf("%s %q is not an absolute path", ToolsDirEnv, dir)
	case tokenUnder(token, dir):
		return fmt.Errorf("%s %s holds the token file %s: every render step may read its tool's directory, so the programs need a directory of their own", ToolsDirEnv, dir, token)
	}
	return nil
}

// stepTool is the program a step starts: from the tools directory when it is set and covers name, else from PATH.
// shown is the path the operator knows, for messages; fromDir is whether it comes from the directory.
func stepTool(name string) (tool, shown string, fromDir bool, err error) {
	dir := currentToolsDir()
	if dir == "" || !inToolsDir(name) {
		tool, err = exec.LookPath(name)
		return tool, tool, false, err
	}
	tool, _, err = toolIn(dir, name)
	return tool, filepath.Join(dir, name), true, err
}

// toolIn is the program name in dir, its links resolved. Every error is an *argosrc.ToolStartError that names the file.
func toolIn(dir, name string) (string, fs.FileInfo, error) {
	real, fi, err := fileInToolsDir(dir, name)
	if err == nil {
		_, err = exec.LookPath(real) // may this user execute it
	}
	if err != nil {
		return "", nil, toolStartErr(filepath.Join(dir, name), name, err)
	}
	return real, fi, nil
}

func toolStartErr(path, name string, err error) error {
	var pe *fs.PathError
	var ee *exec.Error
	if errors.As(err, &ee) { // the reason only: the message names the file already
		err = ee.Err
	} else if errors.As(err, &pe) {
		err = pe.Err
	}
	return &argosrc.ToolStartError{Path: path, Err: fmt.Errorf("%w (%s is set, so no other %s is used)", err, ToolsDirEnv, name)}
}

// fileInToolsDir resolves name in dir to a regular file. The directory itself may be a link (/var/run is one), and so may
// the file, as long as it stays in the directory. A link that leads out is refused: the sandbox grants a step its
// tool's own directory, so the link would widen what a step can read, and it could lead back to the image's own tool.
func fileInToolsDir(dir, name string) (string, fs.FileInfo, error) {
	if !filepath.IsAbs(dir) {
		return "", nil, errors.New("the directory is not an absolute path")
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", nil, fmt.Errorf("the directory cannot be used: %w", err)
	}
	if st, err := os.Stat(root); err != nil {
		return "", nil, fmt.Errorf("the directory cannot be used: %w", err)
	} else if !st.IsDir() {
		return "", nil, fmt.Errorf("%s is not a directory", dir)
	}
	real, err := filepath.EvalSymlinks(filepath.Join(root, name))
	if err != nil {
		return "", nil, err
	}
	if !strings.HasPrefix(real, strings.TrimSuffix(root, "/")+"/") {
		return "", nil, errors.New("it is a link that leads out of the directory")
	}
	fi, err := os.Stat(real)
	if err != nil {
		return "", nil, err
	}
	if !fi.Mode().IsRegular() {
		return "", nil, errors.New("it is not a regular file")
	}
	return real, fi, nil
}

// readToolsVersion is the version file's bytes; fs.ErrNotExist when there is none. The text is not trusted: it is
// bounded here, and only ever shown as a parsed version or quoted.
func readToolsVersion(dir string) ([]byte, error) {
	p, _, err := fileInToolsDir(dir, ToolsVersionFile)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, toolsVersionMax+1))
	if err != nil {
		return nil, err
	}
	if len(b) > toolsVersionMax {
		return nil, fmt.Errorf("it is over %d bytes", toolsVersionMax)
	}
	return b, nil
}

// toolsKey is what the pre-render cache's key holds for the tools: "" for the image's own (the plugin's version stands
// for them), else the directory, the version file's text (or that there is none) and the size and modification time of
// both programs. No process is started for it: Argo CD starts the plugin anew for every render, on a hit too. ok is false
// when any of it cannot be read: the run then has no key, and renders.
func toolsKey(dir string) (key string, ok bool) {
	if dir == "" {
		return "", true
	}
	type program struct {
		Path        string
		Size, MTime int64
	}
	k := struct {
		Dir, Version string
		Programs     []program
	}{Dir: dir, Version: "none"}
	switch b, err := readToolsVersion(dir); {
	case err == nil:
		k.Version = "sha256:" + sumHex(b)
	case !errors.Is(err, fs.ErrNotExist):
		return "", false
	}
	for _, name := range []string{"helm", "kustomize"} {
		p, fi, err := toolIn(dir, name)
		if err != nil {
			return "", false
		}
		k.Programs = append(k.Programs, program{p, fi.Size(), fi.ModTime().UnixNano()})
	}
	b, err := json.Marshal(k)
	return string(b), err == nil
}
