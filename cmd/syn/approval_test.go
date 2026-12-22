package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testAccount = "12345678-1234-1234-1234-123456789013"

type fakeHuginn struct {
	sync.Mutex
	answer            string // empty keeps cards pending
	createCode        int
	cancelCode        int
	createGate        chan struct{}
	prompts, canceled []string
	expiry            time.Time
}

func (f *fakeHuginn) set(change func()) { f.Lock(); defer f.Unlock(); change() }

func (f *fakeHuginn) posts() (n int) { f.set(func() { n = len(f.prompts) }); return }

func (f *fakeHuginn) cancels() (n int) { f.set(func() { n = len(f.canceled) }); return }

func (f *fakeHuginn) row(n int) map[string]any {
	row := map[string]any{"id": fmt.Sprintf("12345678-1234-1234-1234-%012d", n), "account_id": testAccount, "kind": "options",
		"prompt": f.prompts[n], "expires_at": f.expiry, "status": "pending", "delivery_status": "sent"}
	if f.answer != "" {
		index := 0
		if f.answer == "deny" {
			index = 1
		}
		row["status"], row["resolved_by_account_id"] = "resolved", testAccount
		row["response"] = map[string]any{"index": index, "via": "button", "value": f.answer}
	}
	return row
}

func (f *fakeHuginn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct{ Prompt string }
	if r.Method == "POST" {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	f.Lock()
	var n int
	switch r.Method {
	case "POST":
		n = len(f.prompts)
		f.prompts = append(f.prompts, body.Prompt)
		gate, code := f.createGate, f.createCode
		f.Unlock()
		if gate != nil {
			<-gate
		}
		f.Lock()
		defer f.Unlock()
		if code != 0 {
			w.WriteHeader(code)
			return
		}
		w.WriteHeader(201)
	case "PUT":
		defer f.Unlock()
		id, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/v1/interactions/"), "/cancellation")
		if !ok {
			http.NotFound(w, r)
			return
		}
		f.canceled = append(f.canceled, id)
		if f.cancelCode != 0 {
			w.WriteHeader(f.cancelCode)
			return
		}
		fmt.Fprint(w, `{}`)
		return
	default:
		defer f.Unlock()
		fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/v1/interactions/12345678-1234-1234-1234-"), "%d", &n)
	}
	_ = json.NewEncoder(w).Encode(f.row(n))
}

func testBroker(t *testing.T, lifetime time.Duration) (*broker, *fakeHuginn, *atomic.Int32) {
	t.Helper()
	f := &fakeHuginn{expiry: time.Now().Add(time.Minute)}
	issued := new(atomic.Int32)
	k := testAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ttl := time.Hour
		if strings.Contains(r.URL.Path, "/operator/") {
			issued.Add(1)
			ttl = 30 * time.Minute
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": credential{"short-lived", time.Now().Add(ttl)}})
	}))
	h := huginn{api: testAPI(t, f), account: "owner", channel: "telegram", chat: "chat", namespace: "default", cluster: "dev", lifetime: lifetime, cooldown: time.Nanosecond}
	return &broker{clientKey: "test-key", approval: h, issuer: kubernetes{k, "default"}}, f, issued
}

const operatorBody = `{"role":"operator","code":"ABC-234"}`

func send(ctx context.Context, b *broker, body string) int {
	req := httptest.NewRequestWithContext(ctx, "POST", "/v1/credentials", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-key")
	w := httptest.NewRecorder()
	b.ServeHTTP(w, req)
	return w.Code
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("condition never met")
		}
	}
}

// pendingRequest starts an operator request and waits until its card exists.
func pendingRequest(t *testing.T, b *broker, f *fakeHuginn) (context.CancelFunc, <-chan int) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	before, done := f.posts(), make(chan int, 1)
	go func() { done <- send(ctx, b, operatorBody) }()
	eventually(t, func() bool { return f.posts() > before })
	return cancel, done
}

func TestConfirmationCode(t *testing.T) {
	b, f, _ := testBroker(t, 0)
	f.answer = "approve"
	client := testAPI(t, b)
	seen := map[string]bool{}
	for i := range 2 {
		var out, errOut bytes.Buffer
		if err := execCredential(t.Context(), client, "operator", &out, &errOut); err != nil {
			t.Fatal(err)
		}
		code := regexp.MustCompile(`[A-Z2-7]{3}-[A-Z2-7]{3}`).FindString(errOut.String())
		if code == "" || seen[code] || !strings.Contains(f.prompts[i], code) || strings.Contains(out.String(), code) {
			t.Fatalf("code %q stderr %q prompt %q", code, errOut.String(), f.prompts[i])
		}
		seen[code] = true
		var doc struct{ Kind string }
		if json.Unmarshal(out.Bytes(), &doc) != nil || doc.Kind != "ExecCredential" {
			t.Fatalf("stdout %q", out.String())
		}
	}
	var out, errOut bytes.Buffer
	if err := execCredential(t.Context(), client, "user", &out, &errOut); err != nil || errOut.Len() != 0 {
		t.Fatalf("user: %v %q", err, errOut.String())
	}
}

func TestRejectBadCode(t *testing.T) {
	b, f, issued := testBroker(t, 0)
	for _, code := range []string{"", "ABC234", "abc-234", "ABC-23", "ABC-2345", "ABC-018", "ABC-234\n", "ABC-234? Approve"} {
		body, _ := json.Marshal(map[string]string{"role": "operator", "code": code})
		if got := send(t.Context(), b, string(body)); got != 400 {
			t.Errorf("code %q: status %d", code, got)
		}
	}
	if got := send(t.Context(), b, `{"role":"operator"}`); got != 400 {
		t.Errorf("no code: status %d", got)
	}
	if f.posts() != 0 || issued.Load() != 0 {
		t.Error("card or token for a bad code")
	}
}

func TestOneOutstandingApproval(t *testing.T) {
	b, f, issued := testBroker(t, 0)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	codes := make(chan int, 20)
	for range cap(codes) {
		go func() { codes <- send(ctx, b, operatorBody) }()
	}
	for range cap(codes) - 1 {
		if got := <-codes; got != 429 {
			t.Fatalf("status %d", got)
		}
	}
	eventually(t, func() bool { return f.posts() == 1 })
	var out, errOut bytes.Buffer
	err := execCredential(t.Context(), testAPI(t, b), "operator", &out, &errOut)
	if err == nil || out.Len() != 0 {
		t.Fatalf("busy: %v", err)
	}
	for _, want := range []string{"refused", "confirmation code above is void", "Deny any pending card you did not start", "never approve it", "Retry later"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "answer") {
		t.Errorf("message asks to answer the card: %v", err)
	}
	if got := send(t.Context(), b, `{"role":"user"}`); got != 200 {
		t.Fatalf("user blocked: %d", got)
	}
	if f.posts() != 1 || issued.Load() != 0 {
		t.Fatalf("posts %d issued %d", f.posts(), issued.Load())
	}
	cancel()
	<-codes
}

func TestSlotFreedAfterAnswer(t *testing.T) {
	for answer, want := range map[string]int{"approve": 200, "deny": 403} {
		b, f, _ := testBroker(t, 0)
		f.answer = answer
		for range 2 {
			if got := send(t.Context(), b, operatorBody); got != want {
				t.Fatalf("%s: status %d", answer, got)
			}
		}
		if f.posts() != 2 || f.cancels() != 0 {
			t.Fatalf("%s: posts %d cancels %d", answer, f.posts(), f.cancels())
		}
	}
}

func TestDisconnectCancelsCard(t *testing.T) {
	b, f, issued := testBroker(t, 0)
	client := testAPI(t, b)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- execCredential(ctx, client, "operator", new(bytes.Buffer), new(bytes.Buffer)) }()
	eventually(t, func() bool { return f.posts() == 1 })
	cancel()
	if <-done == nil {
		t.Fatal("cancelled request succeeded")
	}
	eventually(t, func() bool { return f.cancels() == 1 })
	if f.canceled[0] != "12345678-1234-1234-1234-000000000000" || issued.Load() != 0 {
		t.Fatalf("cancelled %v issued %d", f.canceled, issued.Load())
	}
	f.set(func() { f.answer = "approve" })
	eventually(t, func() bool { return send(t.Context(), b, operatorBody) == 200 })
}

func TestDisconnectDuringCreate(t *testing.T) {
	b, f, issued := testBroker(t, 0)
	gate := make(chan struct{})
	f.createGate = gate
	cancel, done := pendingRequest(t, b, f)
	cancel()
	close(gate)
	<-done
	if f.cancels() != 1 || issued.Load() != 0 {
		t.Fatalf("cancels %d issued %d", f.cancels(), issued.Load())
	}
}

func TestTimeoutCancelsCard(t *testing.T) {
	b, f, issued := testBroker(t, 400*time.Millisecond)
	if got := send(t.Context(), b, operatorBody); got != 403 {
		t.Fatalf("status %d", got)
	}
	if f.cancels() != 1 || issued.Load() != 0 {
		t.Fatalf("cancels %d issued %d", f.cancels(), issued.Load())
	}
	f.answer = "approve"
	if got := send(t.Context(), b, operatorBody); got != 200 {
		t.Fatalf("slot held: %d", got)
	}
}

func TestSlotHeldUntilExpiry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		set     func(*fakeHuginn)
		cancels int
	}{
		{"cancel fails", func(f *fakeHuginn) { f.cancelCode, f.expiry = 500, time.Now() }, 1},
		{"ambiguous create", func(f *fakeHuginn) { f.createCode = 502 }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const lifetime = 500 * time.Millisecond
			b, f, issued := testBroker(t, lifetime)
			b.approval.cooldown = lifetime / 5
			tc.set(f)
			start := time.Now()
			if got := send(t.Context(), b, operatorBody); got != 403 && got != 502 {
				t.Fatalf("status %d", got)
			}
			if got := send(t.Context(), b, operatorBody); got != 429 {
				t.Fatalf("slot not held: %d", got)
			}
			time.Sleep(2 * b.approval.cooldown)
			if got := send(t.Context(), b, operatorBody); got != 429 {
				t.Fatalf("hold cut to the cooldown: %d", got)
			}
			if f.posts() != 1 || f.cancels() != tc.cancels || issued.Load() != 0 {
				t.Fatalf("posts %d cancels %d issued %d", f.posts(), f.cancels(), issued.Load())
			}
			f.set(func() { f.createCode, f.cancelCode, f.answer, f.expiry = 0, 0, "approve", time.Now().Add(time.Minute) })
			eventually(t, func() bool { return send(t.Context(), b, operatorBody) == 200 })
			if time.Since(start) < lifetime {
				t.Error("released early")
			}
		})
	}
}

func TestRefusedCreateFreesSlot(t *testing.T) {
	b, f, _ := testBroker(t, 0)
	b.approval.cooldown = 0 // the default must not apply to a refused create
	f.createCode = 400
	for range 2 {
		if got := send(t.Context(), b, operatorBody); got != 502 {
			t.Fatalf("status %d", got)
		}
	}
}

const testCooldown = 500 * time.Millisecond

// cooledDown checks that operator requests stay refused until the cooldown ends.
func cooledDown(t *testing.T, b *broker, f *fakeHuginn, created time.Time) {
	t.Helper()
	posts := f.posts()
	for range 20 {
		if got := send(t.Context(), b, operatorBody); got != 429 {
			t.Fatalf("no cooldown: %d", got)
		}
	}
	if got := send(t.Context(), b, `{"role":"user"}`); got != 200 || f.posts() != posts {
		t.Fatalf("user %d posts %d", got, f.posts())
	}
	f.set(func() { f.answer = "approve" })
	eventually(t, func() bool { return send(t.Context(), b, operatorBody) == 200 })
	if time.Since(created) < testCooldown || f.posts() != posts+1 {
		t.Fatalf("released after %v with %d cards", time.Since(created), f.posts()-posts)
	}
}

func TestCooldownAfterAnswer(t *testing.T) {
	for answer, want := range map[string]int{"approve": 200, "deny": 403} {
		t.Run(answer, func(t *testing.T) {
			b, f, _ := testBroker(t, 0)
			b.approval.cooldown, f.answer = testCooldown, answer
			start := time.Now()
			if got := send(t.Context(), b, operatorBody); got != want {
				t.Fatalf("status %d", got)
			}
			cooledDown(t, b, f, start)
		})
	}
}

func TestCooldownAfterDisconnect(t *testing.T) {
	b, f, _ := testBroker(t, 0)
	b.approval.cooldown = testCooldown
	start := time.Now()
	cancel, done := pendingRequest(t, b, f)
	cancel()
	<-done
	if f.cancels() != 1 {
		t.Fatalf("cancels %d", f.cancels())
	}
	cooledDown(t, b, f, start)
}

func TestCooldownOutlastsShortHold(t *testing.T) {
	b, f, _ := testBroker(t, testCooldown/5)
	b.approval.cooldown, f.createCode = testCooldown, 502
	start := time.Now()
	if got := send(t.Context(), b, operatorBody); got != 502 {
		t.Fatalf("status %d", got)
	}
	time.Sleep(testCooldown / 2)
	f.set(func() { f.createCode = 0 })
	cooledDown(t, b, f, start)
}

func TestDefaultCooldown(t *testing.T) {
	b, f, _ := testBroker(t, 0)
	b.approval.cooldown, f.answer = 0, "approve"
	if got := send(t.Context(), b, operatorBody); got != 200 {
		t.Fatalf("status %d", got)
	}
	if got := send(t.Context(), b, operatorBody); got != 429 {
		t.Fatalf("no default cooldown: %d", got)
	}
}

func TestNoCardForGoneClient(t *testing.T) {
	b, f, issued := testBroker(t, 0)
	b.approval.cooldown, f.answer = 0, "approve"
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	send(ctx, b, operatorBody)
	if f.posts() != 0 || issued.Load() != 0 {
		t.Fatalf("posts %d issued %d", f.posts(), issued.Load())
	}
	if got := send(t.Context(), b, operatorBody); got != 200 {
		t.Fatalf("slot held: %d", got)
	}
}
