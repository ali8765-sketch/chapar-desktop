// Package buildinfo holds the values set at build time (packaging/build.sh), so that server names and the
// Google client are never in the public source. License: GPL-3.0-or-later.
package buildinfo

import "strings"

// Set with -ldflags "-X github.com/chapar-vpn/desktop/internal/buildinfo.Name=value".
var (
	Version      = "dev"
	APIBase      string // https://<backend name>
	AllowedHosts string // comma-separated names the tunnel may connect to
	// The Google "Desktop app" client. Its secret is not confidential: Google documents that installed
	// apps cannot keep one, and PKCE protects the sign-in.
	GoogleClientID     string
	GoogleClientSecret string
	// Repo is the public GitHub repository ("owner/name") with the source code and the downloads; empty
	// turns the update check off.
	Repo string
)

// Hosts returns AllowedHosts as a list.
func Hosts() []string {
	var hosts []string
	for _, h := range strings.Split(AllowedHosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}
