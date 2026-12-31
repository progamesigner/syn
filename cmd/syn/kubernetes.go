package main

import (
	"context"
	"fmt"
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
