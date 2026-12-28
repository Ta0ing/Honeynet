package main

import "testing"

func TestDefaultAgentVersion(t *testing.T) {
	if version != "1.0.0" {
		t.Fatalf("default version = %q, want %q", version, "1.0.0")
	}
}
