package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const (
	testToken = "123456:synthetic-token_value"
	testChat  = -1001234567890
	testUser  = 4242
)

type pressed struct {
	from, chat, message int64
	data                string
}

type sentCard struct {
	message             int64
	text, approve, deny string
}

// fakeTelegram keeps updates until getUpdates confirms them, as the real API does.
type fakeTelegram struct {
	sync.Mutex
	t       *testing.T
	wake    chan struct{}
	updates []map[string]any
	last    int64
	cards   []sentCard
	edits   []string
	acks    []string
	polls   int
	status  map[string]int  // forced HTTP status by method
	hang    map[string]bool // methods that never answer
	retry   int             // retry_after in failed answers
	reply   func(chat int64, message int64) any
}

func newFakeTelegram(t *testing.T) *fakeTelegram {
	return &fakeTelegram{t: t, wake: make(chan struct{}, 1), last: 700, status: map[string]int{}, hang: map[string]bool{}}
}

func (f *fakeTelegram) set(change func()) { f.Lock(); defer f.Unlock(); change() }

func (f *fakeTelegram) queue(update map[string]any) {
	f.set(func() {
		f.last++
		update["update_id"] = f.last
		f.updates = append(f.updates, update)
	})
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

func (f *fakeTelegram) press(p pressed) {
	f.queue(map[string]any{"callback_query": map[string]any{
		"id": "query", "from": map[string]any{"id": p.from}, "data": p.data,
		"message": map[string]any{"message_id": p.message, "chat": map[string]any{"id": p.chat}},
	}})
}

func (f *fakeTelegram) card(n int) (c sentCard) {
	f.t.Helper()
	f.set(func() {
		if len(f.cards) <= n {
			f.t.Fatalf("card %d was never sent", n)
		}
		c = f.cards[n]
	})
	return
}

func (f *fakeTelegram) approve(n int) {
	c := f.card(n)
	f.press(pressed{testUser, testChat, c.message, c.approve})
}

func (f *fakeTelegram) deny(n int) {
	c := f.card(n)
	f.press(pressed{testUser, testChat, c.message, c.deny})
}

func (f *fakeTelegram) sent() (n int) { f.set(func() { n = len(f.cards) }); return }

func (f *fakeTelegram) edited() (e []string) { f.set(func() { e = slices.Clone(f.edits) }); return }

func (f *fakeTelegram) pending(offset int64) (out []map[string]any) {
	f.set(func() {
		if offset > 0 {
			f.updates = slices.DeleteFunc(f.updates, func(u map[string]any) bool { return u["update_id"].(int64) < offset })
		}
		out = slices.Clone(f.updates)
	})
	return
}

func (f *fakeTelegram) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	method, ok := strings.CutPrefix(r.URL.Path, "/bot"+testToken+"/")
	if !ok || r.Method != "POST" || r.Header.Get("Authorization") != "" {
		f.t.Error("wrong Telegram request")
	}
	var body struct {
		Chat    int64 `json:"chat_id"`
		Message int64 `json:"message_id"`
		Offset  int64
		Timeout int
		Limit   int
		Allowed []string `json:"allowed_updates"`
		Text    string
		Query   string `json:"callback_query_id"`
		Markup  *struct {
			Rows [][]struct {
				Text string
				Data string `json:"callback_data"`
			} `json:"inline_keyboard"`
		} `json:"reply_markup"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		f.t.Error("invalid Telegram body")
	}
	var status int
	var hang bool
	f.set(func() { status, hang = f.status[method], f.hang[method] })
	if hang {
		<-r.Context().Done()
		return
	}
	if status != 0 {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"ok":false,"error_code":%d,"description":"sensitive","parameters":{"retry_after":%d}}`, status, f.retry)
		return
	}
	var result any = true
	switch method {
	case "sendMessage":
		if body.Chat != testChat || body.Markup == nil || len(body.Markup.Rows) != 1 || len(body.Markup.Rows[0]) != 2 {
			f.t.Fatal("wrong card")
		}
		row := body.Markup.Rows[0]
		if row[0].Text != "Approve" || row[1].Text != "Deny" || len(row[0].Data) > 64 || len(row[1].Data) > 64 {
			f.t.Errorf("wrong buttons %v", row)
		}
		message := int64(0)
		f.set(func() {
			message = int64(len(f.cards) + 1)
			f.cards = append(f.cards, sentCard{message, body.Text, row[0].Data, row[1].Data})
		})
		result = map[string]any{"message_id": message, "chat": map[string]any{"id": body.Chat}}
		if f.reply != nil {
			result = f.reply(body.Chat, message)
		}
	case "getUpdates":
		f.set(func() { f.polls++ })
		if body.Timeout <= 0 || !slices.Equal(body.Allowed, []string{"callback_query"}) {
			f.t.Error("wrong poll")
		}
		updates := f.pending(body.Offset)
		for deadline := time.After(time.Duration(body.Timeout) * time.Second); len(updates) == 0; updates = f.pending(body.Offset) {
			select {
			case <-f.wake:
				continue
			case <-r.Context().Done():
				return
			case <-deadline:
			}
			break
		}
		if updates == nil {
			updates = []map[string]any{}
		}
		if limit := cmp.Or(body.Limit, 100); len(updates) > limit {
			updates = updates[:limit]
		}
		result = updates
	case "answerCallbackQuery":
		f.set(func() { f.acks = append(f.acks, body.Query) })
	case "editMessageText":
		if body.Chat != testChat || body.Message == 0 || body.Markup != nil {
			f.t.Error("wrong edit")
		}
		f.set(func() { f.edits = append(f.edits, body.Text) })
	default:
		f.t.Errorf("unexpected method %s", method)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": result})
}

// memory answers HTTP requests without a network, so tests can run on synctest's clock.
type memory struct{ http.Handler }

func (m memory) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	return w.Result(), nil
}

func (f *fakeTelegram) channel() telegram {
	return telegram{url: "https://telegram.test", token: testToken, chat: testChat, user: testUser, client: &http.Client{Transport: memory{f}}}
}

func TestPressesThatDoNotCount(t *testing.T) {
	for name, change := range map[string]func(*pressed){
		"other user":     func(p *pressed) { p.from = testUser + 1 },
		"other chat":     func(p *pressed) { p.chat = testUser },
		"other message":  func(p *pressed) { p.message++ },
		"other card":     func(p *pressed) { p.data = "approve:" + newID() },
		"no card":        func(p *pressed) { p.data = "approve" },
		"unknown action": func(p *pressed) { p.data = strings.Replace(p.data, "approve", "allow", 1) },
		"empty":          func(p *pressed) { p.data = "" },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b, f, issued := testBroker(t)
				_, done := start(t, b)
				c := f.card(0)
				p := pressed{testUser, testChat, c.message, c.approve}
				change(&p)
				f.press(p)
				synctest.Wait()
				if len(done) != 0 || issued.Load() != 0 || len(f.edited()) != 0 {
					t.Fatal("press ended the approval")
				}
				f.approve(0)
				if got := <-done; got != 200 || issued.Load() != 1 {
					t.Fatalf("status %d issued %d", got, issued.Load())
				}
			})
		})
	}
}

func TestUpdatesWithoutAMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, issued := testBroker(t)
		_, done := start(t, b)
		f.queue(map[string]any{"message": map[string]any{"text": "approve"}})
		f.queue(map[string]any{"callback_query": map[string]any{
			"id": "query", "from": map[string]any{"id": testUser}, "data": f.card(0).approve, "inline_message_id": "1"}})
		synctest.Wait()
		if len(done) != 0 || issued.Load() != 0 {
			t.Fatal("update ended the approval")
		}
		f.deny(0)
		if got := <-done; got != 403 {
			t.Fatalf("status %d", got)
		}
	})
}

func TestPollRecovers(t *testing.T) {
	for _, status := range []int{409, 429, 500, 502} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b, f, _ := testBroker(t)
				f.status["getUpdates"] = status
				_, done := start(t, b)
				time.Sleep(5 * time.Second)
				f.set(func() { f.status["getUpdates"] = 0 })
				f.approve(0)
				if got := <-done; got != 200 {
					t.Fatalf("status %d", got)
				}
			})
		})
	}
}

func TestPollFails(t *testing.T) {
	for status, want := range map[int]time.Duration{401: 0, 404: 0, 500: cardLifetime} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b, f, issued := testBroker(t)
				f.status["getUpdates"] = status
				began := time.Now()
				if got := send(t.Context(), b, operatorBody); got != 502 || issued.Load() != 0 {
					t.Fatalf("status %d issued %d", got, issued.Load())
				}
				if took := time.Since(began); took != want {
					t.Fatalf("took %v", took)
				}
				if e := f.edited(); len(e) != 1 || !strings.HasSuffix(e[0], "Unavailable") {
					t.Fatalf("edits %q", e)
				}
			})
		})
	}
}

func TestPollRecoversThenExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, _ := testBroker(t)
		_, done := start(t, b)
		time.Sleep(99 * time.Second)
		f.set(func() { f.status["getUpdates"] = 500 })
		time.Sleep(1500 * time.Millisecond)
		f.set(func() { f.status["getUpdates"] = 0 })
		if got := <-done; got != 403 {
			t.Fatalf("status %d", got)
		}
		if e := f.edited(); len(e) != 1 || !strings.HasSuffix(e[0], "Expired") {
			t.Fatalf("edits %q", e)
		}
	})
}

func TestPollWaitsAsLongAsTold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, _ := testBroker(t)
		f.status["getUpdates"], f.retry = 429, 60
		var calls atomic.Int32
		ch := f.channel()
		ch.client = &http.Client{Transport: memory{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/getUpdates") {
				calls.Add(1)
			}
			f.ServeHTTP(w, r)
		})}}
		b.approval.verifier = ch
		_, done := start(t, b)
		f.approve(0)
		time.Sleep(59 * time.Second)
		f.set(func() { f.status["getUpdates"] = 0 })
		synctest.Wait()
		if calls.Load() != 1 || len(done) != 0 {
			t.Fatalf("%d polls before the wait ended", calls.Load())
		}
		if got := <-done; got != 200 || calls.Load() != 2 {
			t.Fatalf("status %d after %d polls", got, calls.Load())
		}
	})
}

func TestLargeBacklog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, _ := testBroker(t)
		text := strings.Repeat("x", 300_000)
		for range 20 {
			f.queue(map[string]any{"message": map[string]any{"text": text}})
		}
		_, done := start(t, b)
		f.approve(0)
		if got := <-done; got != 200 {
			t.Fatalf("status %d", got)
		}
	})
}

func TestStalledPollIsRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, _ := testBroker(t)
		f.hang["getUpdates"] = true
		_, done := start(t, b)
		f.set(func() { f.hang["getUpdates"] = false })
		f.approve(0)
		if got := <-done; got != 200 {
			t.Fatalf("status %d", got)
		}
	})
}

func TestTokenStaysSecret(t *testing.T) {
	const secret = "synthetic-token"
	refused := func(status int) *http.Client {
		return &http.Client{Transport: memory{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", r.URL.String())
			http.Error(w, r.URL.String(), status)
		})}}
	}
	badLocation := &http.Client{Transport: memory{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.String()+"%zz")
		w.WriteHeader(302)
	})}}
	// The standard library quotes a malformed response in its error.
	badProtocol := &http.Client{Transport: &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r, err := http.ReadRequest(bufio.NewReader(server))
			if err == nil {
				_, _ = io.Copy(io.Discard, r.Body)
				fmt.Fprintf(server, "%s\r\n\r\n", r.URL)
			}
		}()
		return client, nil
	}}}
	broken := httptest.NewTLSServer(http.NotFoundHandler())
	broken.Close()
	for name, client := range map[string]*http.Client{
		"dial": broken.Client(), "redirect": refused(302), "refused": refused(401), "malformed": refused(200), "bad location": badLocation, "bad protocol": badProtocol,
	} {
		t.Run(name, func(t *testing.T) {
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			ch := telegram{url: broken.URL, token: testToken, chat: testChat, user: testUser, client: client}
			_, sendErr := ch.notify(ctx, card{id: "id", prompt: "prompt"})
			_, pollErr := ch.verify(ctx, card{id: "id"}, 1)
			editErr := ch.close(ctx, card{id: "id"}, 1, "Denied")
			for _, err := range []error{sendErr, pollErr, editErr} {
				if err == nil {
					t.Error("expected an error")
				}
				for e := err; e != nil; e = errors.Unwrap(e) {
					if s := fmt.Sprintf("%v %+v %#v", e, e, e); strings.Contains(s, secret) {
						t.Errorf("token in error %T", e)
					}
				}
			}
		})
	}
}

func TestCertificateErrorsAreLogged(t *testing.T) {
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()
	roots := s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	for want, config := range map[string]*tls.Config{
		"signed by unknown authority": {RootCAs: x509.NewCertPool()},
		"hostname mismatch":           {RootCAs: roots, ServerName: "wrong.test"},
		"has expired":                 {RootCAs: roots, Time: func() time.Time { return time.Now().AddDate(200, 0, 0) }},
	} {
		t.Run(want, func(t *testing.T) {
			b, f, issued := testBroker(t)
			ch := f.channel()
			ch.url, ch.client = s.URL, &http.Client{Transport: &http.Transport{TLSClientConfig: config}}
			b.approval.notifier = ch
			out := captureLog(t)
			if got := send(t.Context(), b, operatorBody); got != 502 || issued.Load() != 0 {
				t.Fatalf("status %d issued %d", got, issued.Load())
			}
			if !strings.Contains(out.String(), want) {
				t.Errorf("no reason in %q", out)
			}
			for _, secret := range []string{"synthetic-token", s.URL, "/bot"} {
				if strings.Contains(out.String(), secret) {
					t.Errorf("%q in %q", secret, out)
				}
			}
		})
	}
}

func TestCertificateDetailsStayOutOfErrors(t *testing.T) {
	const detail = "https://invalid.test/bot" + testToken + "/sendMessage"
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: detail}, DNSNames: []string{detail}}
	for _, cause := range []error{
		x509.UnknownAuthorityError{Cert: cert},
		x509.HostnameError{Certificate: cert, Host: "api.telegram.org"},
		x509.CertificateInvalidError{Cert: cert, Reason: x509.Expired, Detail: detail},
	} {
		err := connectionError(&url.Error{Op: "Post", URL: detail, Err: &tls.CertificateVerificationError{Err: cause}})
		for e := err; e != nil; e = errors.Unwrap(e) {
			if s := fmt.Sprintf("%v %+v %#v", e, e, e); strings.Contains(s, "https://") || strings.Contains(s, testToken) {
				t.Errorf("certificate details in error %T: %s", cause, s)
			}
		}
	}
}
