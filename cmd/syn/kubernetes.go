package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

type kubernetes struct {
	api
	namespace string // where the service accounts live
}

func (k kubernetes) issue(ctx context.Context, role string, ttl time.Duration) (credential, error) {
	path := fmt.Sprintf("/api/v1/namespaces/%s/serviceaccounts/%s/token", k.namespace, role)
	body := map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
		"spec": map[string]int64{"expirationSeconds": int64(ttl / time.Second)}}
	var result struct{ Status credential }
	err := k.call(ctx, http.MethodPost, path, body, &result)
	return result.Status, err
}

func execCredential(ctx context.Context, a api, role string, out, notice io.Writer) error {
	body := map[string]string{"role": role}
	if role == "operator" {
		body["code"] = newCode()
		if _, err := fmt.Fprintf(notice, "syn: confirmation code %s. Approve only the card that shows this code.\n", body["code"]); err != nil {
			return err
		}
	}
	var c credential
	if err := a.call(ctx, http.MethodPost, "/v1/credentials", body, &c); err != nil {
		var status statusError
		if errors.As(err, &status) && status == http.StatusTooManyRequests {
			return errors.New("operator request refused, so the confirmation code above is void. Deny any pending card you did not start; never approve it. Retry later")
		}
		return err
	}
	maxTTL := time.Hour
	if role == "operator" {
		maxTTL = 30 * time.Minute
	}
	if !valid(c, maxTTL) {
		return fmt.Errorf("invalid %s credential", role)
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"apiVersion": "client.authentication.k8s.io/v1", "kind": "ExecCredential", "status": c,
	})
}
