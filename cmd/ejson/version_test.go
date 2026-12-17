package main

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	module := func(v string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Path: "github.com/Shopify/ejson", Version: v}}
	}
	tests := []struct {
		name   string
		linked string
		info   *debug.BuildInfo
		want   string
	}{
		{"release build uses the linked version", "1.7.2", module("v9.9.9"), "1.7.2"},
		{"go install uses the module version", "", module("v1.7.2"), "1.7.2"},
		{"untagged commit uses the pseudo-version", "", module("v1.7.3-0.20261217000000-abcdef123456"), "1.7.3-0.20261217000000-abcdef123456"},
		{"build without version control", "", module("(devel)"), "unknown"},
		{"test binary has no module version", "", module(""), "unknown"},
		{"no build info", "", nil, "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolveVersion(tt.linked, tt.info); got != tt.want {
				t.Errorf("resolveVersion(%q) = %q, want %q", tt.linked, got, tt.want)
			}
		})
	}
}
