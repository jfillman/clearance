package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// source reads clearance-api. It only ever sends GET, and only to /v1/stream?types=records: the exporter's account is a
// record reader, which every other request answers with 403.
type source struct {
	url       string
	tokenFile string
	client    *http.Client
	// idle ends a stream that has sent nothing for this long: the api sends a comment every 15 seconds.
	idle time.Duration
}

// streamed is one record event: the seq of its id line and its data. data is nil when the event was over maxEvent.
// free, when set, gives the data's bytes back to the queue's budget.
type streamed struct {
	seq  int64
	data []byte
	free func()
}

// maxEvent bounds one line of the stream; a record over it is skipped, not buffered.
const maxEvent = 4 << 20

// recordsPath is the one route the exporter calls.
const recordsPath = "/v1/stream?types=records"

// refusedRole is what a 403 means: the account is not a record reader at this clearance-api.
const refusedRole = "clearance-api answered 403: the exporter's service account is not a record reader there. " +
	"It must be in CLEARANCE_API_RECORD_READERS (chart: otelExport.enabled adds it) of a clearance-api that has " +
	"that role, and in neither CLEARANCE_API_NOTIFIERS nor CLEARANCE_API_FEED_READERS"

// get sends one authenticated GET. The projected token is read at every call and never held.
func (s *source) get(ctx context.Context, path string) (*http.Response, error) {
	tok, err := os.ReadFile(s.tokenFile)
	if err != nil {
		return nil, fmt.Errorf("workload token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(s.url, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("clearance-api: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden {
			return nil, errors.New(refusedRole)
		}
		return nil, fmt.Errorf("clearance-api answered %d", resp.StatusCode)
	}
	return resp, nil
}

// head is the newest record's seq, -1 on an empty chain: where a first start begins. A stream opened with no cursor
// names it before anything else, on a line "id: <seq>" with no event. The stream is then dropped and opened again after
// that seq, so a record written from here on is sent.
func (s *source) head(ctx context.Context) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := s.get(ctx, recordsPath)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	line, _, err := readLine(bufio.NewReader(resp.Body), maxEvent)
	if err != nil {
		return 0, fmt.Errorf("stream: reading the head of the chain: %w", err)
	}
	value, ok := bytes.CutPrefix(line, []byte("id: "))
	seq, err := strconv.ParseInt(string(value), 10, 64)
	if !ok || err != nil || seq < -1 {
		return 0, errors.New("clearance-api: the stream does not begin with the head of the chain (an older clearance-api does not send it)")
	}
	return seq, nil
}

// stream sends the records after seq to out, in order, until the stream or ctx ends. It closes out, and returns the
// error that ended it, nil for a stream the api closed.
func (s *source) stream(ctx context.Context, after int64, out chan<- streamed) error {
	defer close(out)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	watchdog := time.AfterFunc(s.idle, cancel)
	defer watchdog.Stop()
	resp, err := s.get(ctx, recordsPath+"&after="+strconv.FormatInt(after, 10))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	r := bufio.NewReader(resp.Body)
	queued := newBudget(maxQueueBytes)
	var event string
	var id *int64
	var data []byte
	tooLong := false
	for {
		watchdog.Reset(s.idle)
		line, long, err := readLine(r, maxEvent)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("stream: %w", err)
		}
		switch {
		case len(line) == 0: // the end of an event
			switch event {
			case "record":
				if id == nil {
					return errors.New("stream: a record event has no id")
				}
				ev := streamed{seq: *id, data: data}
				if tooLong {
					ev.data = nil
				}
				watchdog.Stop() // a slow collector is not a silent stream
				n := len(ev.data)
				if err := queued.acquire(ctx, n); err != nil {
					return err
				}
				ev.free = func() { queued.release(n) }
				select {
				case out <- ev:
				case <-ctx.Done():
					return ctx.Err()
				}
			case "error":
				return errors.New("stream: clearance-api reported a read failure")
			}
			event, id, data, tooLong = "", nil, nil, false
		case bytes.HasPrefix(line, []byte("id: ")):
			n, err := strconv.ParseInt(string(line[4:]), 10, 64)
			if err != nil {
				return errors.New("stream: an event id is not a seq")
			}
			id = &n
		case bytes.HasPrefix(line, []byte("event: ")):
			event = string(line[7:])
		case bytes.HasPrefix(line, []byte("data: ")):
			data, tooLong = line[6:], long
		}
	}
}

// readLine is one line without its newline. A line over max bytes is read to its end and reported long, with only its
// first max bytes returned.
func readLine(r *bufio.Reader, max int) (line []byte, long bool, err error) {
	for {
		part, err := r.ReadSlice('\n')
		if room := max - len(line); len(part) > room {
			long = true
			line = append(line, part[:room]...)
		} else {
			line = append(line, part...)
		}
		switch {
		case err == nil:
			return bytes.TrimSuffix(line, []byte("\n")), long, nil
		case !errors.Is(err, bufio.ErrBufferFull):
			return nil, false, err
		}
	}
}
