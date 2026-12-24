package scan

// Running Flyway. Flyway runs more SQL than the migrations it lists: callbacks, ${placeholders} filled from its
// configuration, initSql, extra locations. This gate tiers none of that, so it refuses all of it: the migrations
// directory holds versioned and repeatable SQL files and nothing else, Flyway has no configuration file and only the
// connection from the environment, and it is given a snapshot of the checked files as its only location.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Runner runs a command and returns its standard output.
type Runner func(ctx context.Context, name string, args []string) ([]byte, error)

// Exec runs the command with this process's environment (Flyway reads FLYWAY_URL, FLYWAY_USER and FLYWAY_PASSWORD from
// it), in a fresh empty directory so it finds no configuration file there, with its standard error passed through.
func Exec(ctx context.Context, name string, args []string) ([]byte, error) {
	wd, err := os.MkdirTemp("", "dbm-flyway")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(wd)
	if strings.ContainsRune(name, filepath.Separator) {
		if name, err = filepath.Abs(name); err != nil {
			return nil, err
		}
	}
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Dir, cmd.Stdout, cmd.Stderr = wd, &out, os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return out.Bytes(), nil
}

// migrationName is a versioned or repeatable SQL migration. Anything else in the directory is refused: a callback
// (afterMigrate.sql), a script configuration (V1__x.sql.conf), an undo or baseline script, a Java or shell migration.
var migrationName = regexp.MustCompile(`^(V[0-9]+([._][0-9]+)*|R)__[A-Za-z0-9_ .-]+\.sql$`)

// files reads the migrations directory, refusing what the gate does not tier.
func files(dir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, e := range entries {
		if !e.Type().IsRegular() || !migrationName.MatchString(e.Name()) {
			return nil, fmt.Errorf("%s: only V<version>__<name>.sql and R__<name>.sql files may be in the migrations directory (no callbacks, subdirectories, links or configuration)",
				filepath.Join(dir, e.Name()))
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		if bytes.Contains(b, []byte("${")) {
			return nil, fmt.Errorf("%s: holds ${: Flyway would replace a placeholder with SQL the gate has not read", filepath.Join(dir, e.Name()))
		}
		out[e.Name()] = b
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s holds no migration", dir)
	}
	return out, nil
}

// Snapshot checks src and replaces dst with a copy of its files: what is scanned, bound and applied. dst is this
// gate's own directory: whatever it held is removed.
func Snapshot(src, dst string) error {
	fs, err := files(src)
	if err != nil {
		return err
	}
	a, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	b, err := filepath.Abs(dst)
	if err != nil {
		return err
	}
	outside := func(from, to string) bool {
		rel, err := filepath.Rel(from, to)
		return err == nil && (rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)))
	}
	if !outside(a, b) || !outside(b, a) {
		return fmt.Errorf("the snapshot %s would replace the migrations %s", dst, src)
	}
	if err := os.RemoveAll(b); err != nil {
		return err
	}
	if err := os.MkdirAll(b, 0o755); err != nil {
		return err
	}
	for name, content := range fs {
		if err := os.WriteFile(filepath.Join(b, name), content, 0o444); err != nil {
			return err
		}
	}
	return nil
}

// allowedEnv is the Flyway configuration the gate accepts from the environment: how to reach the database.
var allowedEnv = map[string]bool{"FLYWAY_URL": true, "FLYWAY_USER": true, "FLYWAY_PASSWORD": true, "FLYWAY_CONNECT_RETRIES": true}

// refusedEnv is read by the Flyway launcher (JAVA_ARGS, CLASSPATH) or by Java itself: each can add code, or move the home
// Flyway reads its configuration from. JAVA_HOME only names the Java to run.
var refusedEnv = []string{"JAVA_ARGS", "CLASSPATH", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"}

// configFiles are the TOML files Flyway loads without being asked (ConfigUtils.getDefaultTomlConfigFileLocations in
// 10.20.1): from the installation's conf directory, the user's home and the directory it runs in, which is Exec's new
// empty one. Flyway merges them, so any of them can add an initSql or a location.
var configFiles = []string{"flyway.toml", "flyway.user.toml"}

// homes are the directories Flyway's Java may take for the user's home: it asks the password database, and takes $HOME
// only where that has no answer, so the two can differ (a CI job container often sets HOME). Both are checked.
func homes() []string {
	var out []string
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		out = append(out, h)
	}
	if u, err := user.Current(); err == nil && u.HomeDir != "" && !slices.Contains(out, u.HomeDir) {
		out = append(out, u.HomeDir)
	}
	return out
}

// installation is the directory of the Flyway launcher behind the command: the launcher follows its own links and takes
// the directory it is in. A wrapper script somewhere else (a package manager's) hides which conf directory Flyway will
// read, so a directory without the installation's lib/flyway is refused. A command that is not found is left to the run.
func installation(flyway string) (string, error) {
	p, err := exec.LookPath(flyway)
	if err != nil {
		return "", nil
	}
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("%s: %w", p, err)
	}
	dir := filepath.Dir(r)
	if s, err := os.Stat(filepath.Join(dir, "lib", "flyway")); err != nil || !s.IsDir() {
		return "", fmt.Errorf("%s has no lib/flyway beside it, so the gate cannot tell which configuration %s reads: give it the launcher of the installation itself, not a wrapper script", r, supportedFlyway)
	}
	return dir, nil
}

// CheckSetup refuses configuration that could make Flyway run SQL the gate has not read: any other FLYWAY_* variable
// (initSql, locations, placeholders, callbacks, configFiles), and, in a home directory or the installation's conf
// directory, a flyway.toml, a flyway.user.toml or a flyway.conf that sets anything.
func CheckSetup(environ, homes []string, flyway string) error {
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if v != "" && slices.Contains(refusedEnv, k) {
			return fmt.Errorf("%s is set: it can add code to Flyway or change where it reads its configuration; unset it for this step", k)
		}
		if strings.HasPrefix(strings.ToUpper(k), "FLYWAY_") && !allowedEnv[k] {
			return fmt.Errorf("%s is set: this gate takes only the connection (FLYWAY_URL, FLYWAY_USER, FLYWAY_PASSWORD, FLYWAY_CONNECT_RETRIES) from the environment", k)
		}
	}
	dirs := slices.Clone(homes)
	install, err := installation(flyway)
	if err != nil {
		return err
	}
	if install != "" {
		dirs = append(dirs, filepath.Join(install, "conf"))
	}
	for _, d := range dirs {
		for _, name := range configFiles {
			// Lstat: a link (even to nothing), a directory or a file that cannot be read is refused like any other.
			toml := filepath.Join(d, name)
			if _, err := os.Lstat(toml); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s exists or cannot be checked: this gate runs %s without a configuration file", toml, supportedFlyway)
			}
		}
		if err := setsNothing(filepath.Join(d, "flyway.conf")); err != nil {
			return err
		}
	}
	return nil
}

// supportedFlyway is what the refusals name: the line this gate supports and the version CI runs (ci/install-flyway.sh).
const supportedFlyway = "Flyway 10.x (tested with 10.20.1)"

// setsNothing accepts a flyway.conf that is absent or holds only blank lines and # comments. Any other line, and a file
// that cannot be read, is refused. Lines end at \n or \r, as Flyway reads them.
func setsNothing(conf string) error {
	if _, err := os.Lstat(conf); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	b, err := os.ReadFile(conf)
	if err != nil {
		return fmt.Errorf("%s cannot be read: %w", conf, err)
	}
	for i, line := range strings.FieldsFunc(string(b), func(r rune) bool { return r == '\n' || r == '\r' }) {
		if l := strings.Trim(line, " \t\f"); l != "" && !strings.HasPrefix(l, "#") {
			return fmt.Errorf("%s: a line that is not a comment (non-empty line %d): this gate supports %s, with no configuration file that sets anything; comment it out", conf, i+1, supportedFlyway)
		}
	}
	return nil
}

// run checks the setup and runs one Flyway command with checked as its only location.
func run(ctx context.Context, r Runner, flyway, checked string, args ...string) ([]byte, error) {
	if r == nil {
		r = Exec
	}
	if err := CheckSetup(os.Environ(), homes(), flyway); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(checked)
	if err != nil {
		return nil, err
	}
	return r(ctx, flyway, append(args, "-locations=filesystem:"+abs, "-skipDefaultCallbacks=true", "-placeholderReplacement=false"))
}

// Describe snapshots the migrations of src into checked, asks Flyway what is pending there and scans it.
func Describe(ctx context.Context, r Runner, flyway, src, checked string) (*Output, error) {
	if err := Snapshot(src, checked); err != nil {
		return nil, err
	}
	raw, err := run(ctx, r, flyway, checked, "info", "-outputType=json")
	if err != nil {
		return nil, err
	}
	return Pending(raw, checked)
}

// Migrate runs `flyway migrate` on the snapshot Describe made, after checking it again.
func Migrate(ctx context.Context, r Runner, flyway, checked string) error {
	if _, err := files(checked); err != nil {
		return err
	}
	_, err := run(ctx, r, flyway, checked, "migrate")
	return err
}
