package slack

import (
	"reflect"
	"strings"
	"testing"
)

// A record stream may begin with an id line and no event or data: the head it starts from. ReadSSE hands no event for it
// and does not carry its id into the event that follows.
func TestReadSSESkipsTheHeadBlock(t *testing.T) {
	const head = "id: 41\nretry: 3000\n: clearance stream\n\n"
	for _, c := range []struct {
		name, in string
		want     []SSEEvent
	}{
		{"the head alone", head, nil},
		{"an empty chain", "id: -1\nretry: 3000\n: clearance stream\n\n", nil},
		{"then an event", head + "id: 42\nevent: clearance\ndata: {}\n\n", []SSEEvent{{ID: "42", Event: "clearance", Data: "{}"}}},
		{"then an event with no id", head + "event: error\ndata: {}\n\n", []SSEEvent{{Event: "error", Data: "{}"}}},
	} {
		var got []SSEEvent
		if err := ReadSSE(strings.NewReader(c.in), func(e SSEEvent) error {
			got = append(got, e)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}
