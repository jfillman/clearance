package server_test

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
)

// SC-11: a real receiver's own packet names the streams it accepted, with their counts and heads; a packet of a stream
// is not this chain's, so publishing it is refused.
func TestPacketsOfAReceiverAndItsStreams(t *testing.T) {
	onStores(t, func(t *testing.T, dsn string) {
		l := newStreamLab(t, dsn, nil)
		a, b := newSender(t, "a-log").grow(120, "a"), newSender(t, "b-log").grow(40, "b")
		l.register("site-a", a, store.SyncBindingCheckpoint, nil).is(t, 201, "")
		l.register("site-b", b, store.SyncBindingCheckpoint, nil).is(t, 201, "")
		l.push("site-a", a.batch("site-a", 0, 100, 120)).is(t, 200, "")
		l.push("site-a", a.batch("site-a", 100, 120, 120)).is(t, 200, "")
		l.push("site-b", b.batch("site-b", 0, 40, 40)).is(t, 200, "")

		now := time.Now().UTC().Add(2 * time.Second)
		own, err := packet.Build(context.Background(), l.core.Store, packet.Params{From: now.Add(-24 * time.Hour), To: now, Now: now, Version: "test"})
		if err != nil {
			t.Fatal(err)
		}
		want := []packet.MirroredStream{{Stream: "site-a", Records: 120, HeadHash: a.hashes()[119]}, {Stream: "site-b", Records: 40, HeadHash: b.hashes()[39]}}
		if got := own.Packet.Header.MirroredNotRead; !slices.Equal(got, want) {
			t.Fatalf("%+v, want %+v", got, want)
		}

		res, err := packet.BuildStream(context.Background(), l.rd(), "site-a", packet.Params{From: now.Add(-365 * 24 * time.Hour), To: now, Now: now, Version: "test"})
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "packet")
		if _, err := packet.Write(context.Background(), dir, res, []string{"json"}, nil); err != nil {
			t.Fatal(err)
		}
		bundle, err := packet.PackDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		l.call("POST", "/v1/packets", adminTok, bundle.JSON).is(t, 409, "")
	})
}
