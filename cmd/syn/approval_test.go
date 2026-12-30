package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type fakeBackend struct{ issued atomic.Int32 }

func (f *fakeBackend) issue(_ context.Context, role string, ttl time.Duration) (credential, error) {
	if role == "operator" {
		f.issued.Add(1)
	}
	return credential{"short-lived", time.Now().Add(ttl)}, nil
}

func testBroker(t *testing.T) (*broker, *fakeTelegram, *atomic.Int32) {
	t.Helper()
	f, k := newFakeTelegram(t), new(fakeBackend)
	return brokerFor(f, k, new(fakeLease)), f, &k.issued
}

func brokerFor(f *fakeTelegram, k *fakeBackend, lock *fakeLease) *broker {
	ch := f.channel()
	return &broker{clientKey: "test-key", issuer: k, approval: &approvals{
		lease:    lease{memoryAPI(f.t, lock), leasePath},
		notifier: ch, verifier: ch, cluster: "dev", namespace: "workloads",
	}}
}

const operatorBody = `{"role":"operator","code":"ABC-234"}`

func send(ctx context.Context, b *broker, body string) int {
	req := httptest.NewRequestWithContext(ctx, "POST", "/v1/credentials", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-key")
	w := httptest.NewRecorder()
	b.ServeHTTP(w, req)
	return w.Code
}

// start sends an operator request and returns once it waits for something.
func start(t *testing.T, b *broker) (context.CancelFunc, <-chan int) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan int, 1)
	go func() { done <- send(ctx, b, operatorBody) }()
	synctest.Wait()
	return cancel, done
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	out := new(bytes.Buffer)
	log.SetOutput(out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return out
}

func TestAnswers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		press   func(*fakeTelegram, int)
		code    int
		issued  int32
		outcome string
	}{
		{"approve", (*fakeTelegram).approve, 200, 1, "Approved"},
		{"deny", (*fakeTelegram).deny, 403, 0, "Denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b, f, issued := testBroker(t)
				_, done := start(t, b)
				if issued.Load() != 0 {
					t.Fatal("issued before the answer")
				}
				text := f.card(0).text
				for _, want := range []string{"ABC-234", "Kubernetes dev", "namespace workloads", "30 minutes"} {
					if !strings.Contains(text, want) {
						t.Errorf("card lacks %q: %s", want, text)
					}
				}
				tc.press(f, 0)
				if got := <-done; got != tc.code || issued.Load() != tc.issued {
					t.Fatalf("status %d issued %d", got, issued.Load())
				}
				synctest.Wait()
				if e := f.edited(); len(e) != 1 || e[0] != text+"\n\n"+tc.outcome || len(f.acks) != 1 {
					t.Fatalf("edits %q acks %d", e, len(f.acks))
				}
			})
		})
	}
}

func TestTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, issued := testBroker(t)
		began := time.Now()
		if got := send(t.Context(), b, operatorBody); got != 403 || time.Since(began) != cardLifetime {
			t.Fatalf("status %d after %v", got, time.Since(began))
		}
		if e := f.edited(); len(e) != 1 || !strings.HasSuffix(e[0], "Expired") {
			t.Fatalf("edits %q", e)
		}
		f.approve(0)
		_, done := start(t, b)
		if len(done) != 0 || issued.Load() != 0 {
			t.Fatal("late press counted")
		}
		f.approve(1)
		if got := <-done; got != 200 || issued.Load() != 1 {
			t.Fatalf("status %d issued %d", got, issued.Load())
		}
	})
}

func TestRepeatedAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, issued := testBroker(t)
		_, done := start(t, b)
		f.approve(0)
		f.approve(0)
		f.deny(0)
		if got := <-done; got != 200 || issued.Load() != 1 {
			t.Fatalf("status %d issued %d", got, issued.Load())
		}
		f.approve(0)
		time.Sleep(cardCooldown)
		_, done = start(t, b)
		if len(done) != 0 || issued.Load() != 1 {
			t.Fatal("a used card answered the next request")
		}
		f.deny(1)
		f.approve(1)
		if got := <-done; got != 403 || issued.Load() != 1 {
			t.Fatalf("status %d issued %d", got, issued.Load())
		}
	})
}

func TestOldButtonAfterRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, k := newFakeTelegram(t), new(fakeBackend)
		f.status["editMessageText"] = 500 // the old card keeps its buttons
		lock := new(fakeLease)
		stop, done := start(t, brokerFor(f, k, lock))
		stop()
		<-done
		f.approve(0)
		time.Sleep(cardCooldown)
		b := brokerFor(f, k, lock)
		_, done = start(t, b)
		f.approve(0)
		synctest.Wait()
		if len(done) != 0 || k.issued.Load() != 0 {
			t.Fatal("a card from before the restart counted")
		}
		f.approve(1)
		if got := <-done; got != 200 || k.issued.Load() != 1 {
			t.Fatalf("status %d issued %d", got, k.issued.Load())
		}
	})
}

func TestSendFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(*fakeTelegram)
		took time.Duration
	}{
		"refused": {func(f *fakeTelegram) { f.status["sendMessage"] = 400 }, 0},
		"error":   {func(f *fakeTelegram) { f.status["sendMessage"] = 500 }, 0},
		"stalled": {func(f *fakeTelegram) { f.hang["sendMessage"] = true }, sendTimeout},
		"no ID":   {func(f *fakeTelegram) { f.reply = func(int64, int64) any { return map[string]any{} } }, 0},
		"other chat": {func(f *fakeTelegram) {
			f.reply = func(chat, message int64) any {
				return map[string]any{"message_id": message, "chat": map[string]any{"id": chat + 1}}
			}
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b, f, issued := testBroker(t)
				tc.set(f)
				began := time.Now()
				if got := send(t.Context(), b, operatorBody); got != 502 || time.Since(began) != tc.took {
					t.Fatalf("status %d after %v", got, time.Since(began))
				}
				if f.polls != 0 || issued.Load() != 0 {
					t.Fatalf("polls %d issued %d", f.polls, issued.Load())
				}
				if got := send(t.Context(), b, operatorBody); got != 429 {
					t.Fatalf("no cooldown: %d", got)
				}
			})
		})
	}
}

func TestOneOutstandingApproval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, issued := testBroker(t)
		codes := make(chan int, 20)
		for range cap(codes) {
			go func() { codes <- send(t.Context(), b, operatorBody) }()
		}
		for range cap(codes) - 1 {
			if got := <-codes; got != 429 {
				t.Fatalf("status %d", got)
			}
		}
		synctest.Wait()
		time.Sleep(cardCooldown)
		var out, errOut bytes.Buffer
		err := execCredential(t.Context(), memoryAPI(t, b), "operator", &out, &errOut)
		if err == nil || out.Len() != 0 {
			t.Fatalf("busy: %v", err)
		}
		for _, want := range []string{"refused", "confirmation code above is void", "Deny any pending card you did not start", "never approve it", "Retry later"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("message lacks %q: %v", want, err)
			}
		}
		if got := send(t.Context(), b, `{"role":"user"}`); got != 200 {
			t.Fatalf("user blocked: %d", got)
		}
		if f.sent() != 1 || issued.Load() != 0 {
			t.Fatalf("cards %d issued %d", f.sent(), issued.Load())
		}
		f.approve(0)
		if got := <-codes; got != 200 || issued.Load() != 1 {
			t.Fatalf("status %d issued %d", got, issued.Load())
		}
	})
}

func TestCooldown(t *testing.T) {
	for name, end := range map[string]func(*fakeTelegram, context.CancelFunc){
		"approve":    func(f *fakeTelegram, _ context.CancelFunc) { f.approve(0) },
		"deny":       func(f *fakeTelegram, _ context.CancelFunc) { f.deny(0) },
		"disconnect": func(_ *fakeTelegram, stop context.CancelFunc) { stop() },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, lock := newFakeTelegram(t), new(fakeLease)
				b := brokerFor(f, new(fakeBackend), lock)
				stop, done := start(t, b)
				time.Sleep(cardCooldown / 2)
				end(f, stop)
				<-done
				b = brokerFor(f, new(fakeBackend), lock)
				time.Sleep(cardCooldown/2 - time.Nanosecond)
				if got := send(t.Context(), b, operatorBody); got != 429 || f.sent() != 1 {
					t.Fatalf("no cooldown: %d with %d cards", got, f.sent())
				}
				if got := send(t.Context(), b, `{"role":"user"}`); got != 200 {
					t.Fatalf("user blocked: %d", got)
				}
				time.Sleep(time.Nanosecond)
				_, done = start(t, b)
				f.approve(1)
				if got := <-done; got != 200 {
					t.Fatalf("held past the cooldown: %d", got)
				}
			})
		})
	}
}

func TestDisconnectClosesCard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, issued := testBroker(t)
		stop, done := start(t, b)
		stop()
		<-done
		if e := f.edited(); len(e) != 1 || !strings.HasSuffix(e[0], "Cancelled") || issued.Load() != 0 {
			t.Fatalf("edits %q issued %d", e, issued.Load())
		}
	})
}

func TestDisconnectDuringSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, issued := testBroker(t)
		gate := make(chan struct{})
		f.reply = func(chat, message int64) any {
			<-gate
			return map[string]any{"message_id": message, "chat": map[string]any{"id": chat}}
		}
		stop, done := start(t, b)
		stop()
		close(gate)
		<-done
		if e := f.edited(); len(e) != 1 || !strings.HasSuffix(e[0], "Cancelled") || issued.Load() != 0 {
			t.Fatalf("edits %q issued %d", e, issued.Load())
		}
	})
}

func TestDisconnectAfterApproval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, issued := testBroker(t)
		f.hang["editMessageText"] = true
		stop, done := start(t, b)
		f.approve(0)
		synctest.Wait()
		stop()
		<-done
		if issued.Load() != 0 {
			t.Fatal("issued after the client disconnected while closing the approved card")
		}
	})
}

func TestNoCardForGoneClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, issued := testBroker(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		send(ctx, b, operatorBody)
		if f.sent() != 0 || issued.Load() != 0 {
			t.Fatalf("cards %d issued %d", f.sent(), issued.Load())
		}
		_, done := start(t, b)
		f.approve(0)
		if got := <-done; got != 200 {
			t.Fatalf("slot held: %d", got)
		}
	})
}

func TestApprovalSurvivesCloseFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, _ := testBroker(t)
		f.hang["answerCallbackQuery"], f.hang["editMessageText"] = true, true
		defer time.Sleep(closeTimeout)
		_, done := start(t, b)
		f.approve(0)
		if got := <-done; got != 200 {
			t.Fatalf("status %d", got)
		}
	})
}

func TestLastSecondAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, issued := testBroker(t)
		f.hang["answerCallbackQuery"] = true
		defer time.Sleep(closeTimeout)
		_, done := start(t, b)
		time.Sleep(cardLifetime - time.Second)
		f.approve(0)
		if got := <-done; got != 200 || issued.Load() != 1 {
			t.Fatalf("status %d issued %d", got, issued.Load())
		}
		if e := f.edited(); len(e) != 1 || !strings.HasSuffix(e[0], "Approved") {
			t.Fatalf("edits %q", e)
		}
	})
}

func TestUnconfirmedCardIsUseless(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, issued := testBroker(t)
		f.reply = func(chat, message int64) any {
			if message == 1 {
				time.Sleep(sendTimeout + time.Second)
			}
			return map[string]any{"message_id": message, "chat": map[string]any{"id": chat}}
		}
		if got := send(t.Context(), b, operatorBody); got != 502 || len(f.edited()) != 0 {
			t.Fatalf("status %d", got)
		}
		time.Sleep(cardCooldown)
		f.approve(0)
		_, done := start(t, b)
		if len(done) != 0 || issued.Load() != 0 {
			t.Fatal("an unconfirmed card counted")
		}
		f.deny(1)
		if got := <-done; got != 403 {
			t.Fatalf("status %d", got)
		}
	})
}

type lateChannel struct{ err error }

func (lateChannel) notify(context.Context, card) (int64, error)      { return 1, nil }
func (lateChannel) close(context.Context, card, int64, string) error { return nil }
func (l lateChannel) verify(ctx context.Context, _ card, _ int64) (bool, error) {
	<-ctx.Done()
	return true, l.err
}

func TestLateApprovalIsRefused(t *testing.T) {
	for err, want := range map[error]int{nil: 403, errors.New("offline"): 502} {
		synctest.Test(t, func(t *testing.T) {
			b, _, issued := testBroker(t)
			b.approval.notifier, b.approval.verifier = lateChannel{}, lateChannel{err}
			if got := send(t.Context(), b, operatorBody); got != want || issued.Load() != 0 {
				t.Fatalf("status %d issued %d", got, issued.Load())
			}
		})
	}
}

func TestLogs(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(*fakeTelegram)
		want string
	}{
		"expired":     {func(*fakeTelegram) {}, "result=denied"},
		"unavailable": {func(f *fakeTelegram) { f.status["sendMessage"] = 401 }, "result=unavailable error=\"HTTP 401\""},
		"close":       {func(f *fakeTelegram) { f.status["editMessageText"] = 400 }, "approval_close=failed error=\"HTTP 400\""},
	} {
		t.Run(name, func(t *testing.T) {
			out := captureLog(t)
			synctest.Test(t, func(t *testing.T) {
				b, f, _ := testBroker(t)
				tc.set(f)
				send(t.Context(), b, operatorBody)
			})
			if s := out.String(); !strings.Contains(s, tc.want) || strings.Contains(s, "synthetic-token") || strings.Contains(s, "sensitive") {
				t.Fatalf("log %q", s)
			}
		})
	}
}

func TestConfirmationCode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, f, _ := testBroker(t)
		client := memoryAPI(t, b)
		seen := map[string]bool{}
		for i := range 2 {
			var out, errOut bytes.Buffer
			done := make(chan error, 1)
			go func() { done <- execCredential(t.Context(), client, "operator", &out, &errOut) }()
			synctest.Wait()
			text := f.card(i).text
			f.approve(i)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			code := regexp.MustCompile(`[A-Z2-7]{3}-[A-Z2-7]{3}`).FindString(errOut.String())
			if code == "" || seen[code] || !strings.Contains(text, code) || strings.Contains(out.String(), code) {
				t.Fatalf("code %q stderr %q card %q", code, errOut.String(), text)
			}
			seen[code] = true
			var doc struct{ Kind string }
			if json.Unmarshal(out.Bytes(), &doc) != nil || doc.Kind != "ExecCredential" {
				t.Fatalf("stdout %q", out.String())
			}
			time.Sleep(cardCooldown)
		}
		var out, errOut bytes.Buffer
		if err := execCredential(t.Context(), client, "user", &out, &errOut); err != nil || errOut.Len() != 0 {
			t.Fatalf("user: %v %q", err, errOut.String())
		}
	})
}

func TestRejectBadCode(t *testing.T) {
	b, f, issued := testBroker(t)
	for _, code := range []string{"", "ABC234", "abc-234", "ABC-23", "ABC-2345", "ABC-018", "ABC-234\n", "ABC-234? Approve"} {
		body, _ := json.Marshal(map[string]string{"role": "operator", "code": code})
		if got := send(t.Context(), b, string(body)); got != http.StatusBadRequest {
			t.Errorf("code %q: status %d", code, got)
		}
	}
	if got := send(t.Context(), b, `{"role":"operator"}`); got != 400 {
		t.Errorf("no code: status %d", got)
	}
	if f.sent() != 0 || issued.Load() != 0 {
		t.Error("card or token for a bad code")
	}
}
