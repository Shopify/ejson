package main

import (
	"runtime/debug"
	"strings"
)

// VERSION is set by the release build with -ldflags "-X main.VERSION=...".
// Builds that don't set it, such as `go install`, report the module version
// that the Go toolchain records in the binary.
var VERSION string

func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		info = nil
	}
	return resolveVersion(VERSION, info)
}

func resolveVersion(linked string, info *debug.BuildInfo) string {
	if linked != "" {
		return linked
	}
	if info != nil && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return strings.TrimPrefix(info.Main.Version, "v")
	}
	return "unknown"
}
