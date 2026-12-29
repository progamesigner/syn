package main

import (
	"bytes"
	"testing"
)

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"version"}, &out); err != nil || out.String() != "dev\n" {
		t.Fatalf("version %q: %v", out.String(), err)
	}
}
