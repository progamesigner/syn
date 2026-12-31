package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   *sync.Once
}

func (l pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l pipeListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }

// lossyConn drops everything in both directions once lost is set, and delays replies while stalled.
type lossyConn struct {
	net.Conn
	lost, stalled atomic.Bool
}

func (c *lossyConn) Write(b []byte) (int, error) {
	if c.lost.Load() {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func (c *lossyConn) Read(b []byte) (int, error) {
	for {
		n, err := c.Conn.Read(b)
		for c.stalled.Load() {
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil || !c.lost.Load() {
			return n, err
		}
	}
}

// overPipes connects client to an in-memory HTTP/2 server and records the connections.
func overPipes(t *testing.T, client *http.Client, h http.HandlerFunc) *[]*lossyConn {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("used %s", r.Proto)
		}
		h(w, r)
	}))
	s.Listener.Close()
	l := pipeListener{make(chan net.Conn), make(chan struct{}), new(sync.Once)}
	s.Listener, s.EnableHTTP2 = l, true
	s.StartTLS()
	t.Cleanup(s.Close)

	conns := new([]*lossyConn)
	tr := client.Transport.(*http.Transport)
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{RootCAs: s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, ServerName: "example.com"}
	tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		c := &lossyConn{Conn: client}
		*conns = append(*conns, c)
		l.conns <- server
		return c, nil
	}
	t.Cleanup(tr.CloseIdleConnections)
	return conns
}

func TestDeadTelegramConnectionIsReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := settings(t)
		ch, err := newTelegram(func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		conns := overPipes(t, ch.client, func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"ok":true,"result":{}}`))
		})
		call := func() error {
			ctx, cancel := context.WithTimeout(t.Context(), sendTimeout)
			defer cancel()
			var out struct{}
			return ch.call(ctx, "sendMessage", struct{}{}, &out)
		}
		if err := call(); err != nil {
			t.Fatal(err)
		}
		(*conns)[0].lost.Store(true)
		began := time.Now()
		if err := call(); err == nil || time.Since(began) > 8*time.Second {
			t.Fatalf("a dead Telegram connection ended after %v: %v", time.Since(began), err)
		}
		if err := call(); err != nil || len(*conns) != 2 {
			t.Fatalf("still failing with %d connections: %v", len(*conns), err)
		}
		time.Sleep(time.Minute)
		if err := call(); err != nil || len(*conns) != 2 {
			t.Fatalf("a healthy connection was dropped: %d connections, %v", len(*conns), err)
		}
	})
}

func TestStalledNetworkKeepsTheWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, err := newAPI("https://example.com", keyFile(t, "test-key"), "")
		if err != nil {
			t.Fatal(err)
		}
		conns := overPipes(t, a.client, func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(40 * time.Second):
			case <-r.Context().Done():
			}
			w.Write([]byte("{}"))
		})
		call := func() error {
			var out struct{}
			return a.call(t.Context(), http.MethodPost, "/", struct{}{}, &out)
		}
		done := make(chan error, 1)
		go func() { done <- call() }()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		(*conns)[0].stalled.Store(true)
		time.Sleep(12 * time.Second)
		(*conns)[0].stalled.Store(false)
		if err := <-done; err != nil || len(*conns) != 1 {
			t.Fatalf("%d connections, %v", len(*conns), err)
		}

		(*conns)[0].lost.Store(true)
		began := time.Now()
		if err := call(); err == nil || time.Since(began) > 30*time.Second {
			t.Fatalf("a dead connection ended after %v: %v", time.Since(began), err)
		}
	})
}
