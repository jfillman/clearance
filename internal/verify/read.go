package verify

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// MaxFile is the most bytes the verifier reads of one file of a packet: a larger file is refused.
const MaxFile = 1 << 30

// maxFile is MaxFile, but in a test.
var maxFile int64 = MaxFile

// packetFile reads one file of the packet. It ends with an error, not with the first MaxFile bytes, when the file is
// larger, and it keeps an error that is not the file's end, for a caller whose decoder says something else about it.
type packetFile struct {
	name string
	r    io.Reader
	n    int64
	max  int64 // 0 is no limit
	err  error
}

func (f *packetFile) Read(p []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	n, err := f.r.Read(p)
	f.n += int64(n)
	switch {
	case f.max > 0 && f.n > f.max:
		f.err = fmt.Errorf("%s is larger than %d bytes", f.name, f.max)
		return 0, f.err
	case err != nil && err != io.EOF:
		f.err = err
	}
	return n, err
}

func (f *packetFile) Close() error {
	if c, ok := f.r.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// open opens a packet file (a slash path inside dir), refusing anything outside it.
func (c *ctx) open(name string) (*packetFile, error) {
	if c.mem != nil {
		if b, ok := c.mem[name]; ok {
			return &packetFile{name: name, r: bytes.NewReader(b)}, nil
		}
		return nil, fmt.Errorf("%s: not in the sample", name)
	}
	if name == "" || strings.Contains(name, "..") || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") {
		return nil, fmt.Errorf("%q is not a path inside the packet", name)
	}
	f, err := os.Open(filepath.Join(c.dir, filepath.FromSlash(name)))
	if err != nil {
		return nil, err
	}
	return &packetFile{name: name, r: f, max: maxFile}, nil
}

// read reads a packet file whole: for the small ones.
func (c *ctx) read(name string) ([]byte, error) {
	if b, ok := c.mem[name]; ok {
		return b, nil
	}
	f, err := c.open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// digest is the SHA-256 of a packet file, in hex.
func (c *ctx) digest(name string) (string, error) {
	f, err := c.open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// eachLine calls fn for each line of a packet file, the first numbered 1. A line has any length and is good until fn
// returns. Newlines at the end of the file end no further line, but a file of nothing else has one empty line. The file
// is always read to its end: with an error, what fn was given is not the file and must be dropped.
func (c *ctx) eachLine(name string, fn func(n int, line []byte)) error {
	f, err := c.open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64<<10)
	n, blank := 0, 0 // the lines given, and the empty ones after them, which count only when another line follows
	give := func(line []byte) {
		n++
		fn(n, line)
	}
	var long []byte // the start of a line that is longer than r's buffer
	for {
		line, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			long = append(long, line...)
			continue
		}
		if err != nil && err != io.EOF {
			return err
		}
		if len(long) > 0 {
			long = append(long, line...)
			line = long
		}
		if text := bytes.TrimSuffix(line, []byte("\n")); len(text) > 0 {
			for ; blank > 0; blank-- {
				give(nil)
			}
			give(text)
		} else if len(line) > 0 {
			blank++
		}
		long = long[:0]
		if err == io.EOF {
			break
		}
	}
	if n == 0 && blank > 0 {
		give(nil)
	}
	return nil
}
