package docsmcp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"
	"testing/fstest"
)

// A corpus whose gzip trailer is damaged is an error, not a corpus: the tar ends before the gzip stream does (#545).
func TestReadArchiveRejectsABadChecksum(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	body := []byte("# Clearance\n")
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "docs/index.md", Size: int64(len(body)), Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	good := buf.Bytes()
	if _, ok, err := ReadArchive(fstest.MapFS{"c/" + ArchiveName: {Data: good}}, "c"); err != nil || !ok {
		t.Fatalf("a good archive: ok=%v err=%v", ok, err)
	}
	bad := append([]byte{}, good...)
	bad[len(bad)-6] ^= 0xff // a byte of the CRC-32 in the gzip trailer
	if _, ok, err := ReadArchive(fstest.MapFS{"c/" + ArchiveName: {Data: bad}}, "c"); err == nil || ok {
		t.Fatalf("a bad checksum was accepted: ok=%v err=%v", ok, err)
	}
}
