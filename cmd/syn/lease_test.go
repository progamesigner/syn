package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestRollingUpdate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeTelegram(t)
		lock := &fakeLease{barrier: make(chan struct{})}
		k := memoryAPI(t, lock)
		codes := make(chan int, 2)
		for range 2 {
			b := configured(t, k, nil)
			b.approval.notifier, b.approval.verifier = f.channel(), f.channel()
			go func() { codes <- send(t.Context(), b, operatorBody) }()
		}
		synctest.Wait()
		close(lock.barrier)
		synctest.Wait()
		if f.sent() != 1 || f.polls != 1 || len(codes) != 1 || <-codes != 429 {
			t.Fatalf("cards %d polls %d", f.sent(), f.polls)
		}
		f.deny(0)
		if got := <-codes; got != 403 {
			t.Fatalf("status %d", got)
		}
	})
}

const leasePath = "/apis/coordination.k8s.io/v1/namespaces/syn-system/leases/syn-approval"

type fakeLease struct {
	sync.Mutex
	version, calls int
	spec           json.RawMessage
	fail           string
	barrier        chan struct{}
}

func (l *fakeLease) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.Lock()
	defer l.Unlock()
	l.calls++
	if r.URL.Path != leasePath || r.Method == l.fail {
		w.WriteHeader(500)
		return
	}
	if r.Method == "PUT" {
		var obj struct {
			Metadata struct{ ResourceVersion string }
			Spec     json.RawMessage
		}
		if json.NewDecoder(r.Body).Decode(&obj) != nil {
			w.WriteHeader(400)
			return
		}
		if obj.Metadata.ResourceVersion != strconv.Itoa(l.version) {
			w.WriteHeader(409)
			return
		}
		l.version++
		l.spec = obj.Spec
	} else if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]string{"name": "syn-approval", "resourceVersion": strconv.Itoa(l.version)}, "spec": l.spec})
	if l.barrier != nil && r.Method == "GET" {
		l.Unlock()
		<-l.barrier
		l.Lock()
	}
}

func TestLeaseExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, lock := newFakeTelegram(t), new(fakeLease)
		old := brokerFor(f, new(fakeBackend), lock).approval.lease
		held, err := old.acquire(t.Context(), "old")
		if err != nil {
			t.Fatal(err)
		}
		b := brokerFor(f, new(fakeBackend), lock)
		time.Sleep(leaseDuration - time.Nanosecond)
		if got := send(t.Context(), b, operatorBody); got != 429 {
			t.Fatalf("status %d", got)
		}
		time.Sleep(time.Nanosecond)
		_, done := start(t, b)
		if err := old.release(t.Context(), held, time.Time{}); err != statusError(409) {
			t.Fatalf("stale release: %v", err)
		}
		if got := send(t.Context(), b, operatorBody); got != 429 {
			t.Fatalf("lost new holder: %d", got)
		}
		f.approve(0)
		if got := <-done; got != 200 {
			t.Fatalf("status %d", got)
		}
	})
}

func TestLeaseUnavailable(t *testing.T) {
	for _, method := range []string{"GET", "PUT"} {
		lock := &fakeLease{fail: method}
		f := newFakeTelegram(t)
		b := brokerFor(f, new(fakeBackend), lock)
		if got := send(t.Context(), b, operatorBody); got != 502 || f.sent() != 0 {
			t.Fatalf("%s: status %d cards %d", method, got, f.sent())
		}
		calls := lock.calls
		if got := send(t.Context(), b, `{"role":"user"}`); got != 200 || lock.calls != calls {
			t.Fatalf("user: status %d calls %d", got, lock.calls)
		}
	}
}

func TestReleaseFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		out := captureLog(t)
		f, lock := newFakeTelegram(t), new(fakeLease)
		_, done := start(t, brokerFor(f, new(fakeBackend), lock))
		lock.fail = "PUT"
		f.approve(0)
		if got := <-done; got != 200 || !strings.Contains(out.String(), "lease_release=failed") {
			t.Fatalf("status %d log %s", got, out)
		}
	})
}
