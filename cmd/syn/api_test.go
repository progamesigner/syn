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

// lossyConn drops everything in both directions once lost is set.
type lossyConn struct {
	net.Conn
	lost atomic.Bool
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
		if err != nil || !c.lost.Load() {
			return n, err
		}
	}
}

func TestDeadConnectionIsReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 {
				t.Errorf("used %s", r.Proto)
			}
			w.Write([]byte("{}"))
		}))
		s.Listener.Close()
		l := pipeListener{make(chan net.Conn), make(chan struct{}), new(sync.Once)}
		s.Listener, s.EnableHTTP2 = l, true
		s.StartTLS()
		defer s.Close()

		a, err := newAPI("https://example.com", keyFile(t, "test-key"), "")
		if err != nil {
			t.Fatal(err)
		}
		var conns []*lossyConn
		tr := a.client.Transport.(*http.Transport)
		tr.Proxy = nil
		tr.TLSClientConfig = &tls.Config{RootCAs: s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
		tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			c := &lossyConn{Conn: client}
			conns = append(conns, c)
			l.conns <- server
			return c, nil
		}
		defer tr.CloseIdleConnections()
		call := func() error {
			ctx, cancel := context.WithTimeout(t.Context(), sendTimeout)
			defer cancel()
			var out struct{}
			return a.call(ctx, http.MethodPost, "/", struct{}{}, &out)
		}
		if err := call(); err != nil {
			t.Fatal(err)
		}
		conns[0].lost.Store(true)
		if call() == nil {
			t.Fatal("the lost connection answered")
		}
		if err := call(); err != nil || len(conns) != 2 {
			t.Fatalf("still failing with %d connections: %v", len(conns), err)
		}
		time.Sleep(time.Minute)
		if err := call(); err != nil || len(conns) != 2 {
			t.Fatalf("a healthy connection was dropped: %d connections, %v", len(conns), err)
		}
	})
}
