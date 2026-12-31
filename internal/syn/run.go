package syn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/google/uuid"

	"github.com/progamesigner/syn/internal/config"
	"github.com/progamesigner/syn/internal/sealed"
)

// ExitCode is how a program started by syn run ended.
type ExitCode int

func (e ExitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// The working directory could belong to anyone, so there is no default path here.
func loadWorkstation() (config.Workstation, error) {
	path := os.Getenv("SYN_CONFIG_FILE")
	if path == "" {
		return config.Workstation{}, errors.New("missing SYN_CONFIG_FILE")
	}
	return config.LoadWorkstation(path)
}

type workstation struct {
	config.Workstation
	api api
}

func newWorkstation(name string) (workstation, error) {
	if !sealed.ValidName(name) {
		return workstation{}, fmt.Errorf("invalid name %q", name)
	}
	c, err := loadWorkstation()
	if err != nil {
		return workstation{}, err
	}
	a, err := newAPI(c.URL, "", c.CAFile)
	if err != nil {
		return workstation{}, err
	}
	a.machineFile, err = workstationFile("LOFN_MACHINE_FILE", "machine.json")
	return workstation{c, a}, err
}

func seal(ctx context.Context, h sealed.Header, in io.Reader, out, notice io.Writer) error {
	w, err := newWorkstation(h.Name)
	if err != nil {
		return err
	}
	to, err := sealed.ParsePublicKey(w.PublicKey)
	if err != nil {
		return err
	}
	content, err := io.ReadAll(io.LimitReader(in, sealed.MaxContent+1))
	if err != nil {
		return err
	}
	h.KID, h.Tenant = w.KID, w.Tenant
	text, err := sealed.Seal(to, h, content)
	if err != nil {
		return err
	}
	file, err := sealed.Parse(text)
	if err != nil {
		return err
	}
	token, err := w.api.lofnToken(ctx, notice)
	if err != nil {
		return err
	}
	var done struct{ Status string }
	if err = w.api.bearer(ctx, token, http.MethodPost, "/v1/files", unlock{Header: file.RawHeader, Key: file.Key}, &done); err != nil {
		return fmt.Errorf("register %s: %w", h.Name, err)
	}
	_, err = fmt.Fprintln(out, text)
	return err
}

func (w workstation) allow(ctx context.Context, name string, notice io.Writer) error {
	var done struct{ Status string }
	return fetch(ctx, w.api, notice, request{ID: uuid.New(), Item: "allow", Code: newCode(), Name: name}, "allowance", nil, &done)
}

func (w workstation) disallow(ctx context.Context, name string, notice io.Writer) error {
	token, err := w.api.lofnToken(ctx, notice)
	if err != nil {
		return err
	}
	var done struct{ Status string }
	err = w.api.bearer(ctx, token, http.MethodDelete, "/v1/allowances/"+name, nil, &done)
	if err == statusError(404) {
		return fmt.Errorf("this machine has no allowance for %s", name)
	}
	return err
}

func (w workstation) run(ctx context.Context, name string, args []string, in io.Reader, out, notice io.Writer) error {
	cmd := exec.Command(args[0], args[1:]...)
	if cmd.Err != nil {
		return cmd.Err
	}
	file, content, err := w.unlock(ctx, name, filepath.Base(args[0]), notice)
	if err != nil {
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, notice
	cmd.Env = os.Environ()
	// Catch signals before the secret reaches a file, so that the file is always removed.
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, forwardedSignals...)
	defer signal.Stop(signals)
	switch file.As {
	case "env":
		variables, err := sealed.Variables(content)
		if err != nil {
			return err
		}
		cmd.Env = append(cmd.Env, variables...)
	case "stdin":
		cmd.Stdin = bytes.NewReader(content)
	case "file":
		path, err := writeSecret(content)
		if err != nil {
			return err
		}
		defer os.Remove(path)
		cmd.Env = append(cmd.Env, file.Variable+"="+path)
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for {
		select {
		case s := <-signals:
			_ = cmd.Process.Signal(s)
		case err = <-done:
			exit, ok := errors.AsType[*exec.ExitError](err)
			if !ok {
				return err
			}
			if status := exit.Sys().(syscall.WaitStatus); status.Signaled() {
				return ExitCode(128 + int(status.Signal()))
			}
			return ExitCode(exit.ExitCode())
		}
	}
}

// unlock never sends the encrypted content to Syn, only its header and sealed key.
func (w workstation) unlock(ctx context.Context, name, program string, notice io.Writer) (sealed.File, []byte, error) {
	fetcher := exec.CommandContext(ctx, w.Fetch[0], append(w.Fetch[1:len(w.Fetch):len(w.Fetch)], name)...)
	fetcher.Stderr = notice
	raw, err := fetcher.Output()
	if err != nil {
		return sealed.File{}, nil, fmt.Errorf("fetch %s: %w", name, err)
	}
	file, err := sealed.Parse(string(bytes.TrimSpace(raw)))
	if err != nil {
		return file, nil, err
	}
	if file.Name != name || file.Tenant != w.Tenant {
		return file, nil, fmt.Errorf("fetched %s of tenant %s instead of %s", file.Name, file.Tenant, name)
	}
	once, err := sealed.NewKey()
	if err != nil {
		return file, nil, err
	}
	u := unlock{file.RawHeader, file.Key, sealed.EncodePublicKey(once.PublicKey())}
	r := request{ID: uuid.New(), Item: "unlock", Code: newCode(), Program: program, unlock: u}
	var result struct{ Key string }
	if err = fetch(ctx, w.api, notice, r, "key", u, &result); err != nil {
		return file, nil, err
	}
	key, err := sealed.UnwrapKey(once, sealed.RequestInfo(r.ID.String()), result.Key)
	if err != nil {
		return file, nil, err
	}
	content, err := file.Open(key)
	return file, content, err
}

func writeSecret(content []byte) (string, error) {
	dir := "/dev/shm"
	if _, err := os.Stat(dir); err != nil {
		dir = ""
	}
	f, err := os.CreateTemp(dir, "syn-*")
	if err != nil {
		return "", err
	}
	_, err = f.Write(content)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
