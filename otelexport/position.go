package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// position is the file that holds the seq of the last record handled.
type position string

// load reads it; found is false on a first start. A file that is not a seq is an error: starting again at the head
// would leave decisions out without saying so.
func (p position) load() (seq int64, found bool, err error) {
	b, err := os.ReadFile(string(p))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	seq, err = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || seq < -1 {
		return 0, false, errors.New("the position file does not hold a seq: " + string(p))
	}
	return seq, true, nil
}

// save replaces the file, so that a stop at any moment leaves the old seq or the new one.
func (p position) save(seq int64) error {
	f, err := os.CreateTemp(filepath.Dir(string(p)), ".position-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // nothing to remove once renamed
	_, err = f.WriteString(strconv.FormatInt(seq, 10) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), string(p))
}
