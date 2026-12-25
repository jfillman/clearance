package personcli

import (
	"bufio"
	"reflect"
	"strings"
	"testing"
)

// A record stream may begin with an id line and no event or data: the head it starts from. It is no event, and its id is
// not carried into the event that follows.
func TestReadEventsSkipsTheHeadBlock(t *testing.T) {
	const head = "id: 41\nretry: 3000\n: clearance stream\n\n"
	for _, c := range []struct {
		name, in string
		want     []sseEvent
	}{
		{"the head alone", head, nil},
		{"an empty chain", "id: -1\nretry: 3000\n: clearance stream\n\n", nil},
		{"then a record", head + "id: 42\nevent: record\ndata: {}\n\n", []sseEvent{{ID: "42", Name: "record", Data: []byte("{}")}}},
		{"then an event with no id", head + "event: error\ndata: {}\n\n", []sseEvent{{Name: "error", Data: []byte("{}")}}},
	} {
		var got []sseEvent
		if err := readEvents(bufio.NewScanner(strings.NewReader(c.in)), func(e sseEvent) bool {
			got = append(got, e)
			return true
		}); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}
