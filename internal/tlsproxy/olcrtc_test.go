package tlsproxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestOLCRTCStatsAttributeAndDrainCumulativeTraffic(t *testing.T) {
	var up atomic.Int64
	up.Store(17)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"keys":{"known":{"up":%d,"down":23},"unknown":{"up":80,"down":90}}}`, up.Load())
	}))
	defer server.Close()
	instance := &olcrtcServer{url: server.URL, done: make(chan struct{}),
		emails: map[string]string{"known": "alice-olcrtc"}, last: make(map[string]olcrtcCounters)}

	first := instance.collect()
	if len(first) != 1 || first[0].Email != "alice-olcrtc" || first[0].Up != 17 || first[0].Down != 23 {
		t.Fatalf("wrong traffic attribution: %+v", first)
	}
	if repeat := instance.collect(); len(repeat) != 0 {
		t.Fatalf("repeated snapshot charged traffic again: %+v", repeat)
	}
	up.Store(29)
	delta := instance.collect()
	if len(delta) != 1 || delta[0].Up != 12 || delta[0].Down != 0 {
		t.Fatalf("expected 12 new upload bytes: %+v", delta)
	}
}
