// Management of the local ~/.ssh/known_hosts file: list learned host keys
// and remove stale entries (e.g. after a host is rebuilt and accept-new
// refuses the changed key).
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh/knownhosts"
)

// KnownHostsEntry is one line of the known_hosts file.
type KnownHostsEntry struct {
	Hosts       string `json:"hosts"` // comma-separated; may be hashed (|1|...)
	KeyType     string `json:"key_type"`
	Fingerprint string `json:"fingerprint"` // SHA256:... like ssh-keygen -lf
}

// userHomeDir is overridable in tests.
var userHomeDir = os.UserHomeDir

// knownHostsPath returns the local known_hosts file.
func knownHostsPath() string {
	home, err := userHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".ssh", "known_hosts")
}

// ListKnownHosts parses the known_hosts file (absent file → empty list).
func ListKnownHosts() ([]KnownHostsEntry, error) {
	data, err := os.ReadFile(knownHostsPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []KnownHostsEntry
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		out = append(out, KnownHostsEntry{
			Hosts:       fields[0],
			KeyType:     fields[1],
			Fingerprint: fingerprintOf(fields[2]),
		})
	}
	return out, nil
}

// fingerprintOf renders the SHA256 fingerprint of a base64-encoded SSH
// public key, in the same form as `ssh-keygen -lf`.
func fingerprintOf(b64 string) string {
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(blob)
	fp := base64.StdEncoding.EncodeToString(h[:])
	return "SHA256:" + strings.TrimRight(fp, "=")
}

// RemoveKnownHost drops every line whose host list contains the normalized
// host[:port] entry. Returns the number of removed lines.
func RemoveKnownHost(host string, port int) (int, error) {
	path := knownHostsPath()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	needle := knownhosts.Normalize(fmt.Sprintf("%s:%d", host, port))
	// Normalize only adds brackets for non-standard ports; for port 22 the
	// plain hostname is the entry form.
	if port == 22 {
		needle = host
	}
	var kept []string
	removed := 0
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		fs := strings.Fields(line)
		if len(fs) >= 1 && hostListContains(fs[0], needle) {
			removed++
			continue
		}
		kept = append(kept, line)
	}
	if removed == 0 {
		return 0, nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(kept, "\n")+"\n"), 0o600); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return 0, err
	}
	return removed, nil
}

func hostListContains(list, needle string) bool {
	for _, h := range strings.Split(list, ",") {
		if h == needle {
			return true
		}
	}
	return false
}
