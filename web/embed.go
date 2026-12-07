// Package web carries the built front end, embedded into the threattracker
// binary so the distroless image needs no extra files.
package web

import "embed"

// Dist holds the Vite build output (web/dist). The dist directory is a build
// artifact and is git-ignored, so the web build must run before go build.
//
//go:embed all:dist
var Dist embed.FS
