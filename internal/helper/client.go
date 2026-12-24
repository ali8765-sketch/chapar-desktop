package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	// MaxRequestBytes is the largest accepted request line, including the newline.
	MaxRequestBytes = 64 << 10
)

// NotAllowed is the code for a caller who is not at this computer (e.g. over SSH).
const NotAllowed = "not_allowed"

// Request is one command sent to the helper. A connect carries either the session token (the helper then
// fetches fresh profiles from the backend itself, D-042) or, for development only, the profiles.
type Request struct {
	Cmd      string `json:"cmd"`
	Mode     string `json:"mode,omitempty"`
	Token    string `json:"token,omitempty"`
	Profiles string `json:"profiles,omitempty"`
}

// Response is the helper's reply; state fields are always filled in.
type Response struct {
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	Code       string `json:"code,omitempty"` // the backend's error code when the backend refused, e.g. "over_quota"
	Connected  bool   `json:"connected"`
	Mode       string `json:"mode"`
	KillSwitch bool   `json:"killswitch"`
}

// ErrUnavailable means the helper is not running or cannot be trusted.
var ErrUnavailable = errors.New("helper: not available")

// Call sends one request and reads one response.
func Call(socket string, req Request) (Response, error) {
	var resp Response
	c, err := dial(socket, 5*time.Second)
	if err != nil {
		return resp, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(60 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return resp, fmt.Errorf("helper: send: %w", err)
	}
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return resp, fmt.Errorf("helper: read response: %w", err)
	}
	return resp, nil
}
