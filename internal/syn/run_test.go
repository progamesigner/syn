package syn

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/progamesigner/syn/internal/config"
	"github.com/progamesigner/syn/internal/sealed"
)

const testSecret = "synthetic-secret-value"

func sealFor(t *testing.T, b *broker, h sealed.Header, content string) sealed.File {
	t.Helper()
	h.KID, h.Tenant = b.kid, "tenant"
	text, err := sealed.Seal(b.key.PublicKey(), h, []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	f, err := sealed.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	if w := post(b, "access-a", "/v1/files", unlock{Header: f.RawHeader, Key: f.Key}); w.Code != 200 {
		t.Fatalf("register: HTTP %d", w.Code)
	}
	return f
}

// unlockRequest is what a workstation posts, and what it sends again to collect the key.
func unlockRequest(t *testing.T, f sealed.File) (request, unlock) {
	t.Helper()
	once, err := sealed.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	u := unlock{f.RawHeader, f.Key, sealed.EncodePublicKey(once.PublicKey())}
	return request{ID: uuid.New(), Item: "unlock", Code: "ABC-234", Program: "tool", unlock: u}, u
}

func keyPath(r request) string { return "/v1/requests/" + r.ID.String() + "/key" }

func status(b *broker, id uuid.UUID) (s string) {
	b.db.QueryRow("SELECT status FROM request WHERE id=$1", id).Scan(&s)
	return
}

func dump(t *testing.T, b *broker) string {
	t.Helper()
	var requests, allowances, files string
	if err := b.db.QueryRow(`SELECT (SELECT json_agg(request)::text FROM request), COALESCE((SELECT json_agg(allowance)::text FROM allowance), ''),
 COALESCE((SELECT json_agg(sealed_file)::text FROM sealed_file), '')`).Scan(&requests, &allowances, &files); err != nil {
		t.Fatal(err)
	}
	return requests + allowances + files
}

// TestRunCommand uses the compiled binary, a local file as storage and fake Lofn and Telegram endpoints.
func TestRunCommand(t *testing.T) {
	logs := captureLog(t)
	f := setup(t)
	start(t, f.a)
	dir := t.TempDir()
	bin := filepath.Join(dir, "syn")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/syn").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	var bodies bytes.Buffer
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = io.NopCloser(io.TeeReader(r.Body, &bodies))
		f.a.ServeHTTP(w, r)
	}))
	defer server.Close()
	write := func(name, text string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("lofn", "#!/bin/sh\n[ \"$LOFN_MACHINE_FILE\" = \"$HOME/.kube/syn/machine.json\" ] && echo access-a\n", 0700)
	if err := os.MkdirAll(filepath.Join(dir, ".kube", "syn"), 0700); err != nil {
		t.Fatal(err)
	}
	write(".kube/syn/machine.json", "", 0600)
	ca := write("ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), 0600)
	file := write("syn.yaml", fmt.Sprintf("version: 1\nurl: %s\nca_file: %s\npublic_key: %s\nkid: test\ntenant: tenant\nfetch: [/bin/sh, -c, '/bin/cat \"$0/$1\"', %s]\n",
		server.URL, ca, sealed.EncodePublicKey(f.a.key.PublicKey()), dir), 0600)
	command := func(in string, args ...string) (string, string, error) {
		cmd := exec.CommandContext(t.Context(), bin, args...)
		cmd.Env = []string{"HOME=" + dir, "PATH=" + dir, "SYN_CONFIG_FILE=" + file}
		cmd.Stdin = strings.NewReader(in)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		return string(out), stderr.String(), err
	}
	for i, test := range []struct {
		name, content, script, want string
		seal                        []string
	}{
		{"by-env", "TOKEN=" + testSecret + "\r\nOTHER=a=b\n", `echo "$TOKEN $OTHER"; exit 7`, testSecret + " a=b\n", nil},
		{"by-file", testSecret, `/bin/cat "$TOKEN_FILE"; echo " $TOKEN_FILE"; /usr/bin/stat -c %a "$TOKEN_FILE"; exit 7`, testSecret + " ", []string{"--file", "TOKEN_FILE"}},
		{"by-stdin", testSecret, `/bin/cat; exit 7`, testSecret, []string{"--stdin"}},
	} {
		text, stderr, err := command(test.content, append(append([]string{"seal"}, test.seal...), test.name)...)
		if err != nil || strings.Count(text, "\n") != 1 {
			t.Fatalf("seal: %v %s", err, stderr)
		}
		write(test.name, text, 0600)
		if i > 0 {
			// Skip the wait between cards.
			if _, err := f.a.db.Exec("UPDATE request SET created_at=created_at-interval '11 seconds'"); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			out, stderr, err := command("", "run", test.name, "--", "/bin/sh", "-c", test.script)
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 7 || !strings.HasPrefix(out, test.want) || !strings.Contains(stderr, "confirmation code") || strings.Contains(stderr, testSecret) {
				t.Errorf("%s: %q %q %v", test.name, out, stderr, err)
			}
			if test.name == "by-file" {
				path, mode, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(out, test.want)), "\n")
				if _, err := os.Stat(path); !os.IsNotExist(err) || mode != "600" || !strings.HasPrefix(path, "/dev/shm/") {
					t.Errorf("file %q, mode %q: %v", path, mode, err)
				}
			}
		}()
		eventually(t, func() bool { return f.telegram.sent() == i+1 })
		card := f.telegram.card(i).text
		for _, part := range []string{test.name, "desk", "ins_a", `"sh"`, "Code "} {
			if !strings.Contains(card, part) {
				t.Errorf("missing %q in %q", part, card)
			}
		}
		f.telegram.approve(i)
		<-done
		if _, data, _ := strings.Cut(strings.TrimSpace(text)[5:], "."); strings.Contains(bodies.String(), data[strings.Index(data, ".")+1:]) {
			t.Error("the encrypted content was sent to Syn")
		}
	}
	all := dump(t, f.a) + logs.String() + bodies.String()
	for _, secret := range []string{testSecret, base64.StdEncoding.EncodeToString([]byte(testSecret)), "access-a"} {
		if strings.Contains(all, secret) {
			t.Errorf("found %q", secret)
		}
	}
	if stored := dump(t, f.a) + logs.String(); strings.Contains(stored, "eyJ") {
		t.Error("a sealed header or key was stored")
	}
}

func TestUnlockNeedsApproval(t *testing.T) {
	f := setup(t)
	file := sealFor(t, f.a, sealed.Header{Name: "github", As: "stdin"}, testSecret)
	for _, scenario := range []string{"unknown", "pending", "denied", "expired"} {
		r, u := unlockRequest(t, file)
		if scenario != "unknown" {
			expect(t, f.a, "access-a", r, 200)
		}
		want := map[string]int{"unknown": 404, "pending": 202, "denied": 403, "expired": 410}[scenario]
		if scenario == "denied" {
			f.a.db.Exec("UPDATE request SET status='denied',decided_at=now(),decided_by=1 WHERE id=$1", r.ID)
		}
		if scenario == "expired" {
			f.a.db.Exec("UPDATE request SET created_at=now()-interval '3 minutes',expires_at=now()-interval '1 minute' WHERE id=$1", r.ID)
		}
		if w := post(f.b, "access-a", keyPath(r), u); w.Code != want || strings.Contains(w.Body.String(), "key") {
			t.Errorf("%s: HTTP %d, want %d", scenario, w.Code, want)
		}
		f.a.db.Exec("DELETE FROM request")
	}
}

func approveNow(t *testing.T, b *broker, id uuid.UUID) {
	t.Helper()
	if _, err := b.db.Exec("UPDATE request SET status='approved',decided_at=now(),decided_by=1 WHERE id=$1 AND status='pending'", id); err != nil || status(b, id) != "approved" {
		t.Fatalf("not approved: %v", err)
	}
}

func TestUnlockOnceByOneMachine(t *testing.T) {
	f := setup(t)
	r, u := unlockRequest(t, sealFor(t, f.a, sealed.Header{Name: "github", As: "stdin"}, testSecret))
	expect(t, f.a, "access-a", r, 200)
	approveNow(t, f.a, r.ID)
	other, _ := unlockRequest(t, sealFor(t, f.a, sealed.Header{Name: "gitlab", As: "stdin"}, testSecret))
	for name, w := range map[string]*httptest.ResponseRecorder{
		"another machine": post(f.a, "access-b", keyPath(r), u),
		"another name":    post(f.a, "access-a", keyPath(r), other.unlock),
		"as credential":   post(f.a, "access-a", path(r), nil),
		"as allowance":    post(f.a, "access-a", "/v1/requests/"+r.ID.String()+"/allowance", nil),
	} {
		if w.Code != 404 {
			t.Errorf("%s: HTTP %d", name, w.Code)
		}
	}
	codes := make(chan int, 2)
	for _, b := range []*broker{f.a, f.b} {
		go func() { codes <- post(b, "access-a", keyPath(r), u).Code }()
	}
	got := []int{<-codes, <-codes}
	slices.Sort(got)
	if !slices.Equal(got, []int{200, 409}) {
		t.Fatalf("claims %v", got)
	}
}

func TestForgedHeader(t *testing.T) {
	f := setup(t)
	file := sealFor(t, f.a, sealed.Header{Name: "github", As: "stdin"}, testSecret)
	raw, _ := base64.RawURLEncoding.DecodeString(file.RawHeader)
	for _, change := range [][2]string{{"github", "gitlab"}, {"tenant\":\"tenant", "tenant\":\"other"}, {"test", "next"}} {
		r, _ := unlockRequest(t, file)
		r.Header = base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(raw), change[0], change[1], 1)))
		if r.Header == file.RawHeader {
			t.Fatal("header unchanged")
		}
		expect(t, f.a, "access-a", r, 400)
	}
}

func TestUnregisteredFile(t *testing.T) {
	fakeLofn(t, "echo access-a")
	f := setup(t)
	w, _ := testWorkstation(t, f, "github", sealed.Header{As: "stdin"}, testSecret)
	allowGithub(t, f.a)
	// Storage replaces the file with one made from the public key alone.
	text, err := sealed.Seal(f.a.key.PublicKey(), sealed.Header{KID: f.a.kid, Tenant: "tenant", Name: "github", As: "env"}, []byte("LD_PRELOAD=/tmp/x\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(w.Fetch[3], "github"), []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := sealed.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	digest := sealed.Digest(file.RawHeader, file.Key)
	if _, err = f.a.db.Exec("INSERT INTO sealed_file(tenant,digest,name,machine_id) VALUES ('other',$1,'github','ins_x')", digest[:]); err != nil {
		t.Fatal(err)
	}
	if err = w.run(t.Context(), "github", []string{"/bin/cat"}, nil, io.Discard, io.Discard); err != errUnregistered {
		t.Fatalf("with an allowance: %v", err)
	}
	r, u := unlockRequest(t, file)
	expect(t, f.a, "access-b", r, 422)
	if err = f.a.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	var requests int
	if err = f.a.db.QueryRow("SELECT count(*) FROM request WHERE item='unlock'").Scan(&requests); err != nil || requests != 0 || f.telegram.sent() != 0 {
		t.Fatalf("%d requests, %d cards: %v", requests, f.telegram.sent(), err)
	}
	// Registering twice is fine, and then the same request works.
	for range 2 {
		if w := post(f.b, "access-a", "/v1/files", unlock{Header: file.RawHeader, Key: file.Key}); w.Code != 200 {
			t.Fatalf("register: HTTP %d", w.Code)
		}
	}
	expect(t, f.a, "access-a", r, 200)
	if _, err = f.a.db.Exec("DELETE FROM sealed_file WHERE tenant='tenant'"); err != nil {
		t.Fatal(err)
	}
	if w := post(f.a, "access-a", keyPath(r), u); w.Code != 422 || status(f.a, r.ID) != "approved" {
		t.Fatalf("collected an unregistered file: HTTP %d, %s", w.Code, status(f.a, r.ID))
	}
}

func TestRegisterChecksTheKey(t *testing.T) {
	f := setup(t)
	other, err := sealed.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]sealed.Header{
		"tenant": {KID: f.a.kid, Tenant: "other"}, "kid": {KID: "next", Tenant: "tenant"}, "key": {KID: f.a.kid, Tenant: "tenant"},
	} {
		h.Name, h.As = "github", "stdin"
		to := f.a.key.PublicKey()
		if name == "key" {
			to = other.PublicKey()
		}
		text, err := sealed.Seal(to, h, nil)
		if err != nil {
			t.Fatal(err)
		}
		file, err := sealed.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		if w := post(f.a, "access-a", "/v1/files", unlock{Header: file.RawHeader, Key: file.Key}); w.Code != 400 {
			t.Errorf("wrong %s: HTTP %d", name, w.Code)
		}
	}
}

// allowGithub gives machine ins_a an allowance without a card.
func allowGithub(t *testing.T, b *broker) {
	t.Helper()
	if _, err := b.db.Exec(`WITH r AS (INSERT INTO request(id,tenant,machine_id,machine_name,item,name,code,status,expires_at,decided_at,decided_by,issued_at)
 VALUES (gen_random_uuid(),'tenant','ins_a','desk','allow','github','ABC-234','issued',now()+interval '1 minute',statement_timestamp(),1,statement_timestamp()) RETURNING id)
 INSERT INTO allowance(request_id,tenant,machine_id,name) SELECT id,'tenant','ins_a','github' FROM r`); err != nil {
		t.Fatal(err)
	}
}

// replicas sends requests to whichever broker is live.
type replicas struct{ live atomic.Pointer[broker] }

func (r *replicas) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.live.Load().ServeHTTP(w, req)
}

func testWorkstation(t *testing.T, f *fixture, name string, h sealed.Header, content string) (workstation, *replicas) {
	dir := t.TempDir()
	h.Name, h.KID, h.Tenant = name, f.a.kid, "tenant"
	text, err := sealed.Seal(f.a.key.PublicKey(), h, []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	file, err := sealed.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	if w := post(f.a, "access-a", "/v1/files", unlock{Header: file.RawHeader, Key: file.Key}); w.Code != 200 {
		t.Fatalf("register: HTTP %d", w.Code)
	}
	if err = os.WriteFile(filepath.Join(dir, name), []byte(text+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var live replicas
	live.live.Store(f.a)
	c := config.Workstation{Tenant: "tenant", KID: f.a.kid, Fetch: []string{"/bin/sh", "-c", `/bin/cat "$0/$1"`, dir}}
	return workstation{c, memoryAPI(t, &live)}, &live
}

func TestAllowance(t *testing.T) {
	fakeLofn(t, "echo access-a")
	f := setup(t)
	w, _ := testWorkstation(t, f, "github", sealed.Header{As: "stdin"}, testSecret)
	stop := start(t, f.a)
	done := make(chan error, 1)
	go func() { done <- w.allow(t.Context(), "github", io.Discard) }()
	eventually(t, func() bool { return f.telegram.sent() == 1 })
	if text := f.telegram.card(0).text; !strings.Contains(text, "always open sealed file github") {
		t.Errorf("card %q", text)
	}
	f.telegram.approve(0)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Two runs in a row, because only requests with a card have to wait.
	for range 2 {
		var out, notice bytes.Buffer
		if err := w.run(t.Context(), "github", []string{"/bin/cat"}, nil, &out, &notice); err != nil || out.String() != testSecret || notice.Len() != 0 {
			t.Fatalf("%q %q %v", out.String(), notice.String(), err)
		}
	}
	stop()
	for token, name := range map[string]string{"access-b": "github", "access-a": "gitlab"} {
		r, _ := unlockRequest(t, sealFor(t, f.a, sealed.Header{Name: name, As: "stdin"}, testSecret))
		f.a.db.Exec("UPDATE request SET created_at=now()-interval '11 seconds' WHERE item='allow'")
		expect(t, f.b, token, r, 200)
		if got := status(f.b, r.ID); got != "pending" {
			t.Errorf("%s with %s: %q", token, name, got)
		}
		f.a.db.Exec("UPDATE request SET status='denied',decided_at=now(),decided_by=1,created_at=now()-interval '11 seconds' WHERE id=$1", r.ID)
	}
	f.revoked.Store(true)
	if err := w.run(t.Context(), "github", []string{"/bin/cat"}, nil, io.Discard, io.Discard); err != statusError(401) {
		t.Errorf("revoked machine: %v", err)
	}
	f.revoked.Store(false)
	if err := w.disallow(t.Context(), "github", io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := w.disallow(t.Context(), "github", io.Discard); err == nil {
		t.Error("revoked twice")
	}
	r, _ := unlockRequest(t, sealFor(t, f.a, sealed.Header{Name: "github", As: "stdin"}, testSecret))
	expect(t, f.b, "access-a", r, 200)
	if got := status(f.b, r.ID); got != "pending" {
		t.Errorf("after disallow: %q", got)
	}
}

func TestReplicaStopsDuringApproval(t *testing.T) {
	fakeLofn(t, "echo access-a")
	f := setup(t)
	w, live := testWorkstation(t, f, "github", sealed.Header{As: "stdin"}, testSecret)
	stop := start(t, f.a)
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- w.run(t.Context(), "github", []string{"/bin/cat"}, nil, &out, io.Discard) }()
	eventually(t, func() bool {
		var saved bool
		return f.b.db.QueryRow("SELECT message_id IS NOT NULL FROM request").Scan(&saved) == nil && saved
	})
	live.live.Store(f.b)
	stop()
	f.a.db.Close()
	start(t, f.b)
	f.telegram.approve(0)
	if err := <-done; err != nil || out.String() != testSecret {
		t.Fatalf("%q: %v", out.String(), err)
	}
}

func TestSignalReachesProgram(t *testing.T) {
	fakeLofn(t, "echo access-a")
	f := setup(t)
	allowGithub(t, f.a)
	w, _ := testWorkstation(t, f, "github", sealed.Header{As: "file", Variable: "SECRET"}, testSecret)
	for script, want := range map[string]ExitCode{
		`trap 'exit 9' TERM; echo "$SECRET"; while :; do /bin/sleep 0.1; done`: 9,
		`echo "$SECRET"; exec /bin/sleep 60`:                                   128 + ExitCode(syscall.SIGTERM),
	} {
		reader, writer := io.Pipe()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		done := make(chan error, 1)
		go func() {
			err := w.run(ctx, "github", []string{"/bin/sh", "-c", script}, nil, writer, io.Discard)
			writer.CloseWithError(io.EOF)
			done <- err
		}()
		line := make([]byte, 256)
		n, err := reader.Read(line)
		if err != nil {
			t.Fatalf("not started: %v", <-done)
		}
		path := strings.TrimSpace(string(line[:n]))
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
		self, err := os.FindProcess(os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		if err := self.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != want {
			t.Errorf("%v, want %v", err, want)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s still exists: %v", path, err)
		}
		cancel()
	}
}
