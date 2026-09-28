// known_hosts management tests (gap 3).
package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func base64Of(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func withFakeHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	old := userHomeDir
	userHomeDir = func() (string, error) { return home, nil }
	t.Cleanup(func() { userHomeDir = old })
	return home
}

func TestKnownHostsListAndRemove(t *testing.T) {
	home := withFakeHome(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(sshDir, "known_hosts")
	content := strings.Join([]string{
		"[127.0.0.1]:2222 ssh-ed25519 " + base64Of(make([]byte, 32)) + " comment",
		"example.com ssh-rsa " + base64Of([]byte("rsa-key-blob")),
		"# a comment",
		"",
	}, "\n")
	if err := os.WriteFile(kh, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	entries, err := ListKnownHosts()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	if entries[0].Hosts != "[127.0.0.1]:2222" || entries[0].KeyType != "ssh-ed25519" {
		t.Fatalf("entry0=%+v", entries[0])
	}
	if !strings.HasPrefix(entries[0].Fingerprint, "SHA256:") {
		t.Fatalf("fingerprint=%q", entries[0].Fingerprint)
	}

	removed, err := RemoveKnownHost("127.0.0.1", 2222)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed=%d", removed)
	}
	entries, _ = ListKnownHosts()
	if len(entries) != 1 || entries[0].Hosts != "example.com" {
		t.Fatalf("after remove: %+v", entries)
	}

	// Removing a non-entry is a no-op.
	removed, err = RemoveKnownHost("nope.example", 22)
	if err != nil || removed != 0 {
		t.Fatalf("noop remove: %d %v", removed, err)
	}
}

func TestKnownHostsListEmpty(t *testing.T) {
	withFakeHome(t)
	entries, err := ListKnownHosts()
	if err != nil || len(entries) != 0 {
		t.Fatalf("%+v %v", entries, err)
	}
}
