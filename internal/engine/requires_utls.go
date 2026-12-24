//go:build !with_utls

package engine

// The REALITY client of the core exists only in builds with the with_utls tag; without it every
// connection would fail at run time. Build with: go build -tags with_utls ./...
var _ = mustBuildWithTagWithUTLS
