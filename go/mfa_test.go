// Interactive (keyboard-interactive / MFA) auth tests (gap 6).
package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func mfaServer(t *testing.T) *testSSHServer {
	t.Helper()
	return newTestSSHServer(t, map[string]string{"u": "pw"}, "mfa", "123456", 0)
}

func openMFA(t *testing.T, mcp *Server, port int, mutate func(*SshOpenParams)) (SshOpenOut, error) {
	t.Helper()
	p := SshOpenParams{
		Host: "127.0.0.1", Port: ptr(port), User: "mfa", Password: "pw",
		UseAgent: ptr(false), UseSSHConfig: ptr(false), HostKeyPolicy: "off",
		InteractiveAuth: ptr(true),
	}
	if mutate != nil {
		mutate(&p)
	}
	_, out, err := mcp.sshOpen(context.Background(), nil, p)
	return out, err
}

func TestInteractiveAuthPendingThenAnswer(t *testing.T) {
	srv := mfaServer(t)
	defer srv.close()
	mcp := NewServer(&SessionManager{}, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)

	pending, err := openMFA(t, mcp, srv.port(), nil)
	if err != nil {
		t.Fatalf("ssh_open should return pending, got error: %v", err)
	}
	if pending.AuthID == "" || len(pending.Prompts) != 1 || !strings.Contains(pending.Prompts[0], "Verification code") {
		t.Fatalf("pending out: %+v", pending)
	}

	// Wrong answer: the handshake completes with a failure.
	_, _, err = mcp.sshAuthAnswer(context.Background(), nil, SshAuthAnswerParams{AuthID: pending.AuthID, Answers: []string{"000000"}})
	if err == nil {
		t.Fatal("wrong code must fail the handshake")
	}

	// Right answer: session opens.
	pending2, err := openMFA(t, mcp, srv.port(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, out, err := mcp.sshAuthAnswer(context.Background(), nil, SshAuthAnswerParams{AuthID: pending2.AuthID, Answers: []string{"123456"}})
	if err != nil {
		t.Fatalf("answer: %v", err)
	}
	if out.SessionID == "" || out.ShellKind == "" {
		t.Fatalf("open out: %+v", out)
	}
	if got := mcp.sessions.Get(out.SessionID); got == nil {
		t.Fatal("session not registered after auth_answer")
	}

	// The auth_id is single-use.
	_, _, err = mcp.sshAuthAnswer(context.Background(), nil, SshAuthAnswerParams{AuthID: pending2.AuthID, Answers: []string{"123456"}})
	if err == nil || !strings.Contains(err.Error(), "unknown or expired") {
		t.Fatalf("reuse must be rejected: %v", err)
	}
}

func TestInteractiveAuthPreloadedAnswers(t *testing.T) {
	srv := mfaServer(t)
	defer srv.close()
	mcp := NewServer(&SessionManager{}, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)

	out, err := openMFA(t, mcp, srv.port(), func(p *SshOpenParams) {
		p.MfaAnswers = []string{"123456"}
	})
	if err != nil {
		t.Fatalf("preloaded answers should complete synchronously: %v", err)
	}
	if out.SessionID == "" || out.AuthID != "" {
		t.Fatalf("out: %+v", out)
	}
}

func TestLegacyAuthUnchangedWithoutInteractiveFlag(t *testing.T) {
	srv := mfaServer(t)
	defer srv.close()
	mcp := NewServer(&SessionManager{}, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)

	// Legacy behavior: KBI prompts answered with the password → server denies.
	_, _, err := mcp.sshOpen(context.Background(), nil, SshOpenParams{
		Host: "127.0.0.1", Port: ptr(srv.port()), User: "mfa", Password: "pw",
		UseAgent: ptr(false), UseSSHConfig: ptr(false), HostKeyPolicy: "off",
	})
	if err == nil {
		t.Fatal("legacy path must fail against an MFA-only user")
	}
}

var _ = time.Now
