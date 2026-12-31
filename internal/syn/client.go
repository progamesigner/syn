package syn

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gofrs/flock"
	"github.com/google/uuid"
)

func execCredential(ctx context.Context, a api, role string, out, notice io.Writer) error {
	var c credential
	machine, err := workstationFile("LOFN_MACHINE_FILE", "machine.json")
	if err != nil {
		return err
	}
	a.machineFile = machine
	if role == "user" {
		c, err = cachedUser(ctx, a, notice)
	} else {
		c, err = fetchCredential(ctx, a, notice, request{ID: uuid.New(), Item: role, Code: newCode()})
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"apiVersion": "client.authentication.k8s.io/v1", "kind": "ExecCredential", "status": c,
	})
}

func fetchCredential(ctx context.Context, a api, notice io.Writer, r request) (credential, error) {
	var c credential
	if err := fetch(ctx, a, notice, r, "credential", nil, &c); err != nil {
		return credential{}, err
	}
	ttl := time.Hour
	if r.Item == "operator" {
		ttl = 30 * time.Minute
	}
	if !valid(c, ttl) {
		return credential{}, fmt.Errorf("invalid %s credential", r.Item)
	}
	return c, nil
}

func workstationFile(env, name string) (string, error) {
	if path := os.Getenv(env); path != "" {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(home, ".kube", "syn", name)
	_, err = os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return path, err
}

func (a api) lofnToken(ctx context.Context, notice io.Writer) (string, error) {
	cmd := exec.CommandContext(ctx, "lofn", "token", a.url)
	if a.machineFile != "" {
		cmd.Env = append(os.Environ(), "LOFN_MACHINE_FILE="+a.machineFile)
	}
	cmd.Stderr = notice
	raw, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("lofn token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return "", errors.New("invalid Lofn token")
	}
	return token, nil
}

// fetch makes a request and collects its result, which a user request returns at once.
func fetch(ctx context.Context, a api, notice io.Writer, r request, result string, body, out any) error {
	ctx, cancel := context.WithTimeout(ctx, cardLifetime)
	defer cancel()
	token, err := a.lofnToken(ctx, notice)
	if err != nil {
		return err
	}
	if r.Item == "user" {
		return a.bearer(ctx, token, http.MethodPost, "/v1/requests", r, out)
	}
	var created struct{ Status string }
	for {
		err = a.bearer(ctx, token, http.MethodPost, "/v1/requests", r, &created)
		if err == nil {
			break
		}
		if err == statusError(422) {
			return errUnregistered
		}
		if err == statusError(429) {
			return fmt.Errorf("%s request refused. Deny any pending card you did not start", r.Item)
		}
		if err = waitForRetry(ctx, err); err != nil {
			return err
		}
	}
	if created.Status == "pending" {
		if _, err = fmt.Fprintf(notice, "syn: confirmation code %s. Approve only the card that shows this code.\n", r.Code); err != nil {
			return err
		}
	}
	for {
		err = a.bearer(ctx, token, http.MethodPost, "/v1/requests/"+r.ID.String()+"/"+result, body, out)
		if err == nil {
			return nil
		}
		switch err {
		case statusError(403):
			return fmt.Errorf("%s request denied", r.Item)
		case statusError(422):
			return errUnregistered
		case statusError(410):
			return fmt.Errorf("%s request expired", r.Item)
		case statusError(409):
			return fmt.Errorf("%s request already spent", r.Item)
		}
		if err = waitForRetry(ctx, err); err != nil {
			return err
		}
	}
}

func waitForRetry(ctx context.Context, err error) error {
	var status statusError
	if errors.As(err, &status) && status != 202 && status != 503 && status != 504 {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Second):
		return nil
	}
}

func cachedUser(ctx context.Context, a api, notice io.Writer) (credential, error) {
	var c credential
	home, err := os.UserHomeDir()
	if err != nil {
		return c, err
	}
	dir := filepath.Join(home, ".kube", "syn")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return c, err
	}
	lock := flock.New(filepath.Join(dir, ".lock"))
	if err = lock.Lock(); err != nil {
		return c, err
	}
	defer lock.Unlock()
	key := sha256.Sum256([]byte(a.url + "\x00" + a.machineFile))
	path := filepath.Join(dir, fmt.Sprintf("user-%x.json", key))
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return c, err
	}
	cached := json.Unmarshal(raw, &c) == nil && valid(c, time.Hour)
	if cached && time.Until(c.Expiration) > 5*time.Minute {
		return c, nil
	}
	fresh, err := fetchCredential(ctx, a, notice, request{ID: uuid.New(), Item: "user"})
	if err != nil {
		if cached && valid(c, time.Hour) {
			return c, nil
		}
		return credential{}, err
	}
	tmp, err := os.CreateTemp(dir, ".user-*")
	if err != nil {
		return c, err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(fresh)
	closeErr := tmp.Close()
	if err != nil {
		return c, err
	}
	if closeErr != nil {
		return c, closeErr
	}
	return fresh, os.Rename(tmp.Name(), path)
}
