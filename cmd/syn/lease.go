package main

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

const (
	leaseTimeout = 5 * time.Second
	// The request deadline bounds all polls, even if acquisition stalls. Allow 10s for clock skew.
	leaseDuration = requestTimeout + closeTimeout + 10*time.Second
)

type lease struct {
	api
	path string
}

type leaseObject struct {
	APIVersion string                     `json:"apiVersion"`
	Kind       string                     `json:"kind"`
	Metadata   map[string]json.RawMessage `json:"metadata"`
	Spec       struct {
		Holder  string `json:"holderIdentity"`
		Renew   string `json:"renewTime"`
		Seconds int    `json:"leaseDurationSeconds"`
	} `json:"spec"`
}

func (l lease) update(ctx context.Context, obj leaseObject, id string, start time.Time, duration time.Duration) (leaseObject, error) {
	obj.Spec.Holder = id
	obj.Spec.Renew = start.Add(time.Microsecond - time.Nanosecond).UTC().Format("2006-01-02T15:04:05.000000Z")
	obj.Spec.Seconds = int(duration / time.Second)
	var result leaseObject
	err := l.call(ctx, http.MethodPut, l.path, obj, &result)
	return result, err
}

func (l lease) acquire(parent context.Context, id string) (leaseObject, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), leaseTimeout)
	defer cancel()
	var obj leaseObject
	if err := l.call(ctx, http.MethodGet, l.path, nil, &obj); err != nil {
		return obj, err
	}
	if obj.Spec.Holder != "" {
		start, err := time.Parse(time.RFC3339, obj.Spec.Renew)
		if err != nil {
			return obj, err
		}
		if time.Now().Before(start.Add(time.Duration(obj.Spec.Seconds) * time.Second)) {
			return obj, errBusy
		}
	}
	held, err := l.update(ctx, obj, id, time.Now(), leaseDuration)
	if err == statusError(http.StatusConflict) {
		return held, errBusy
	}
	return held, err
}

func (l lease) release(parent context.Context, held leaseObject, sent time.Time) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), leaseTimeout)
	defer cancel()
	// The resourceVersion returned by acquisition fences out a superseded holder.
	id := held.Spec.Holder
	if sent.IsZero() || time.Since(sent) >= cardCooldown {
		id = ""
		sent = time.Now()
	}
	_, err := l.update(ctx, held, id, sent, cardCooldown)
	return err
}
