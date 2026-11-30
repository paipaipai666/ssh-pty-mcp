// Core behaviour against a REAL sshd, migrated from the docker-only e2e so it
// also runs against an external target (SPM_E2E_HOST/SPM_E2E_PORT). Covers the
// scenarios that never needed docker inside the test: PTY persistence,
// interactive prompts, the screen model, security modes, session limits,
// ProxyJump through an open session, local/remote port forwards, the host-key
// cycle, the servers.toml registry and the audit trail.
//
// Run with: SPM_E2E=1 go test -run TestE2ECore -v .
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// coreParams builds open params for whatever target the e2e is pointed at.
func coreParams(host string, port int, user, pass string, mutate func(*SshOpenParams)) SshOpenParams {
	p := SshOpenParams{
		Host: host, Port: &port, User: user, Password: pass,
		HostKeyPolicy: "off", UseAgent: boolPtr(false), UseSSHConfig: boolPtr(false),
	}
	if mutate != nil {
		mutate(&p)
	}
	return p
}

func TestE2ECore(t *testing.T) {
	host, port, user, password := e2eSSHD(t)
	ctx := context.Background()
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	srv := NewServer(&SessionManager{}, NewAuditLog(auditPath), 16)

	open := func(t *testing.T, mutate func(*SshOpenParams)) string {
		t.Helper()
		_, out, err := srv.sshOpen(ctx, nil, coreParams(host, port, user, password, mutate))
		if err != nil {
			t.Fatalf("ssh_open: %v", err)
		}
		return out.SessionID
	}

	// ── PTY state survives across calls ────────────────────────────────────
	t.Run("shell_persistence", func(t *testing.T) {
		id := open(t, nil)
		defer srv.sshClose(ctx, nil, SessionParams{SessionID: id})
		e2eRun(t, srv, id, "cd /tmp && export SPM_MARK=42")
		res := e2eRun(t, srv, id, "pwd; echo mark=$SPM_MARK")
		if !strings.Contains(res.Output, "/tmp") || !strings.Contains(res.Output, "mark=42") {
			t.Fatalf("cwd/env did not survive: %q", res.Output)
		}
		if res.ExitCode == nil || *res.ExitCode != 0 {
			t.Fatalf("exit code: %+v", res)
		}
		// A failing command reports its status, not just output.
		bad := e2eRun(t, srv, id, "false")
		if bad.ExitCode == nil || *bad.ExitCode != 1 {
			t.Fatalf("false should exit 1, got %+v", bad)
		}
	})

	// ── interactive prompt: type + expect ──────────────────────────────────
	t.Run("interactive_prompt", func(t *testing.T) {
		id := open(t, nil)
		defer srv.sshClose(ctx, nil, SessionParams{SessionID: id})
		if _, _, err := srv.sshType(ctx, nil, SshTypeParams{
			SessionID: id, Text: "read -p 'Name? ' n; echo \"got $n\"\n",
		}); err != nil {
			t.Fatal(err)
		}
		if _, ex, err := srv.sshExpect(ctx, nil, SshExpectParams{
			SessionID: id, Pattern: "Name\\?", TimeoutMS: 10000,
		}); err != nil || !ex.Matched {
			t.Fatalf("prompt not seen: %+v %v", ex, err)
		}
		if _, _, err := srv.sshType(ctx, nil, SshTypeParams{SessionID: id, Text: "bob\n"}); err != nil {
			t.Fatal(err)
		}
		if _, ex, err := srv.sshExpect(ctx, nil, SshExpectParams{
			SessionID: id, Pattern: "got bob", TimeoutMS: 10000,
		}); err != nil || !ex.Matched {
			t.Fatalf("answer not echoed: %+v %v", ex, err)
		}
	})

	// ── TUI: the screen model and the virtual keyboard ─────────────────────
	t.Run("tui_screen_and_press", func(t *testing.T) {
		id := open(t, nil)
		defer srv.sshClose(ctx, nil, SessionParams{SessionID: id})
		if _, _, err := srv.sshType(ctx, nil, SshTypeParams{SessionID: id, Text: "top\n"}); err != nil {
			t.Fatal(err)
		}
		_, scr, err := srv.sshScreen(ctx, nil, SshScreenParams{
			SessionID: id, Wait: "quiet", SettleMS: 1000, TimeoutMS: 8000,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.ToLower(scr.Screen), "load average") {
			t.Fatalf("top not rendered on the screen model:\n%s", scr.Screen)
		}
		if _, _, err := srv.sshPress(ctx, nil, SshPressParams{SessionID: id, Key: "q"}); err != nil {
			t.Fatal(err)
		}
		if _, ex, err := srv.sshExpect(ctx, nil, SshExpectParams{
			SessionID: id, Pattern: "\\$", TimeoutMS: 10000,
		}); err != nil || !ex.Matched {
			t.Fatalf("no prompt after q: %+v %v", ex, err)
		}
	})

	// ── readonly mode blocks mutations, allows reads ───────────────────────
	t.Run("readonly_mode", func(t *testing.T) {
		id := open(t, func(p *SshOpenParams) { p.Mode = "readonly" })
		defer srv.sshClose(ctx, nil, SessionParams{SessionID: id})
		if r := e2eRun(t, srv, id, "df -h /"); r.ExitCode == nil || *r.ExitCode != 0 {
			t.Fatalf("read-only command should run: %+v", r)
		}
		_, _, err := srv.sshShell(ctx, nil, SshShellParams{SessionID: id, Command: "rm -rf /tmp/anything", TimeoutMS: 10000})
		mustErrContains(t, err, "readonly", "rm in readonly")
		_, _, err = srv.sshExec(ctx, nil, SshExecParams{SessionID: id, Command: "kill -9 1", TimeoutMS: 10000})
		mustErrContains(t, err, "readonly", "exec in readonly")
		_, _, err = srv.fileWrite(ctx, nil, FileWriteParams{SessionID: id, Path: "/tmp/ro.txt", Content: "x", Mode: "overwrite"})
		mustErrContains(t, err, "readonly", "file_write in readonly")
	})

	// ── restricted mode: allowlist, no segment or substitution bypass ──────
	t.Run("restricted_mode", func(t *testing.T) {
		id := open(t, func(p *SshOpenParams) {
			p.Mode = "restricted"
			p.Allow = []string{"^df"}
		})
		defer srv.sshClose(ctx, nil, SessionParams{SessionID: id})
		if r := e2eRun(t, srv, id, "df -h /"); r.ExitCode == nil || *r.ExitCode != 0 {
			t.Fatalf("allowlisted command should run: %+v", r)
		}
		_, _, err := srv.sshShell(ctx, nil, SshShellParams{SessionID: id, Command: "ls /tmp", TimeoutMS: 10000})
		mustErrContains(t, err, "restricted", "not allowlisted")
		_, _, err = srv.sshShell(ctx, nil, SshShellParams{SessionID: id, Command: "df -h; ls /tmp", TimeoutMS: 10000})
		mustErrContains(t, err, "restricted", "second segment")
		_, _, err = srv.sshShell(ctx, nil, SshShellParams{SessionID: id, Command: "df `ls`", TimeoutMS: 10000})
		mustErrContains(t, err, "substitution", "command substitution")
	})

	// ── the session limit is enforced ──────────────────────────────────────
	t.Run("session_limit", func(t *testing.T) {
		limited := NewServer(&SessionManager{}, NewAuditLog(filepath.Join(t.TempDir(), "audit2.jsonl")), 1)
		_, first, err := limited.sshOpen(ctx, nil, coreParams(host, port, user, password, nil))
		if err != nil {
			t.Fatalf("first open: %v", err)
		}
		defer limited.sshClose(ctx, nil, SessionParams{SessionID: first.SessionID})
		_, _, err = limited.sshOpen(ctx, nil, coreParams(host, port, user, password, func(p *SshOpenParams) { p.Force = true }))
		mustErrContains(t, err, "session limit reached", "second open")
	})

	// ── ProxyJump through an OPEN session: the connection really goes via the
	// bastion (127.0.0.1:22 only exists inside the target host) ────────────
	t.Run("proxyjump_via_session", func(t *testing.T) {
		jumpbox := open(t, func(p *SshOpenParams) { p.Name = "jumpbox" })
		defer srv.sshClose(ctx, nil, SessionParams{SessionID: jumpbox})
		self := e2eRun(t, srv, jumpbox, "hostname")
		selfHost := strings.TrimSpace(self.Output)

		_, jumped, err := srv.sshOpen(ctx, nil, coreParams(host, 22, user, password, func(p *SshOpenParams) {
			p.Host = "127.0.0.1" // the target's loopback, reached FROM the bastion
			p.ProxyJump = "jumpbox"
		}))
		if err != nil {
			t.Fatalf("open via proxy_jump: %v", err)
		}
		defer srv.sshClose(ctx, nil, SessionParams{SessionID: jumped.SessionID})
		got := strings.TrimSpace(e2eRun(t, srv, jumped.SessionID, "hostname").Output)
		if got != selfHost {
			t.Fatalf("landed on %q, want %q (the bastion's own loopback)", got, selfHost)
		}
		// And a bastion that cannot reach the port says so, in those words.
		closed := 1 // sshd is not on :1 inside the container
		_, _, err = srv.sshOpen(ctx, nil, coreParams(host, closed, user, password, func(p *SshOpenParams) {
			p.Host = "127.0.0.1"
			p.ProxyJump = "jumpbox"
		}))
		mustErrContains(t, err, "bastion cannot reach", "unreachable through the bastion")
	})

	// ── local forward: the remote's own sshd through a local listener ──────
	t.Run("forward_local", func(t *testing.T) {
		id := open(t, nil)
		defer srv.sshClose(ctx, nil, SessionParams{SessionID: id})
		_, f, err := srv.sshForwardOpen(ctx, nil, SshForwardOpenParams{
			SessionID: id, Kind: "local", ListenHost: "127.0.0.1", ListenPort: intPtr(0),
			TargetHost: "127.0.0.1", TargetPort: intPtr(22),
		})
		if err != nil {
			t.Fatalf("open -L: %v", err)
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(f.ListenPort))
		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial the forward: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 8)
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "SSH-2.0-" {
			t.Fatalf("banner through the tunnel: %q %v", buf, err)
		}
		conn.Close()
		if _, _, err := srv.sshForwardClose(ctx, nil, SshForwardCloseParams{ForwardID: f.ForwardID}); err != nil {
			t.Fatalf("close -L: %v", err)
		}
		if _, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
			t.Fatal("listener still accepting after close")
		}
	})

	// ── remote forward: the target listens, the dial happens here ──────────
	t.Run("forward_remote", func(t *testing.T) {
		id := open(t, nil)
		defer srv.sshClose(ctx, nil, SessionParams{SessionID: id})
		echo, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer echo.Close()
		go func() {
			for {
				c, err := echo.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte("HELLO_FROM_TEST"))
				c.Close()
			}
		}()
		echoPort := echo.Addr().(*net.TCPAddr).Port
		_, f, err := srv.sshForwardOpen(ctx, nil, SshForwardOpenParams{
			SessionID: id, Kind: "remote", ListenHost: "127.0.0.1", ListenPort: intPtr(0),
			TargetHost: "127.0.0.1", TargetPort: &echoPort,
		})
		if err != nil {
			t.Fatalf("open -R: %v", err)
		}
		defer srv.sshForwardClose(ctx, nil, SshForwardCloseParams{ForwardID: f.ForwardID})
		// Connect from inside the target (no docker CLI needed).
		_, res, err := srv.sshExec(ctx, nil, SshExecParams{
			SessionID: id,
			Command:   fmt.Sprintf("(sleep 1; echo) | nc -w 3 127.0.0.1 %d", f.ListenPort),
			TimeoutMS: 15000,
		})
		if err != nil {
			t.Fatalf("-R roundtrip: %v", err)
		}
		if !strings.Contains(res.Stdout, "HELLO_FROM_TEST") {
			t.Fatalf("-R did not reach this side: %q", res.Stdout)
		}
	})

	// ── host-key cycle: mismatch refused, ssh_known_hosts recovers ─────────
	t.Run("hostkey_cycle", func(t *testing.T) {
		// Isolate known_hosts: the real ~/.ssh/known_hosts must not be touched.
		khHome := t.TempDir()
		oldHome := userHomeDir
		userHomeDir = func() (string, error) { return khHome, nil }
		defer func() { userHomeDir = oldHome }()

		// Seed a WRONG key for this host:port, as if the server had been
		// rebuilt with a new host key.
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sshPub, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(khHome, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		entry := knownhosts.Line([]string{knownhosts.Normalize(net.JoinHostPort(host, strconv.Itoa(port)))}, sshPub)
		khPath := filepath.Join(khHome, ".ssh", "known_hosts")
		if err := os.WriteFile(khPath, []byte(entry+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		_, _, err = srv.sshOpen(ctx, nil, coreParams(host, port, user, password, func(p *SshOpenParams) {
			p.HostKeyPolicy = "accept-new"
		}))
		if err == nil {
			t.Fatal("a changed host key must be refused under accept-new")
		}
		if !strings.Contains(err.Error(), CodeHostkey) && !strings.Contains(strings.ToLower(err.Error()), "host") {
			t.Fatalf("refusal should name the host key: %v", err)
		}

		// Recovery path: drop the stale entry, then accept-new learns again.
		_, removed, err := srv.sshKnownHosts(ctx, nil, SshKnownHostsParams{Action: "remove", Host: host, Port: intPtr(port)})
		if err != nil {
			t.Fatalf("known_hosts remove: %v", err)
		}
		if removed.Removed < 1 {
			t.Fatalf("nothing was removed: %+v", removed)
		}
		_, learned, err := srv.sshOpen(ctx, nil, coreParams(host, port, user, password, func(p *SshOpenParams) {
			p.HostKeyPolicy = "accept-new"
		}))
		if err != nil {
			t.Fatalf("accept-new should learn after the stale key was removed: %v", err)
		}
		defer srv.sshClose(ctx, nil, SessionParams{SessionID: learned.SessionID})
		text, err := os.ReadFile(khPath)
		if err != nil || !strings.Contains(string(text), knownhosts.Normalize(net.JoinHostPort(host, strconv.Itoa(port)))) {
			t.Fatalf("the real key was not learned: %v %q", err, text)
		}
	})

	// ── servers.toml registry, including the optional overwrite flag ───────
	t.Run("registry", func(t *testing.T) {
		tomlPath := filepath.Join(t.TempDir(), "servers.toml")
		t.Setenv("SSH_PTY_MCP_SERVERS", tomlPath)
		p := intPtr(port)
		_, added, err := srv.sshAddServer(ctx, nil, SshAddServerParams{
			Name: "sbx", Host: host, Port: p, User: user, Password: password,
		}) // overwrite omitted on purpose: it must be optional
		if err != nil {
			t.Fatalf("add without overwrite: %v", err)
		}
		if added.Overwritten {
			t.Fatalf("a fresh entry is not an overwrite: %+v", added)
		}
		_, _, err = srv.sshAddServer(ctx, nil, SshAddServerParams{
			Name: "sbx", Host: host, Port: p, User: user, Password: password,
		})
		mustErrContains(t, err, "already exists", "duplicate without overwrite")
		yes := true
		_, replaced, err := srv.sshAddServer(ctx, nil, SshAddServerParams{
			Name: "sbx", Host: host, Port: p, User: user, Password: password, Overwrite: &yes,
		})
		if err != nil || !replaced.Overwritten {
			t.Fatalf("overwrite=true should replace: %+v %v", replaced, err)
		}
		_, listed, err := srv.sshListServers(ctx, nil, struct{}{})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, s := range listed.Servers {
			if s.Name == "sbx" && s.Port != nil && *s.Port == port {
				found = true
			}
		}
		if !found {
			t.Fatalf("sbx missing from the listing: %+v", listed)
		}
		_, opened, err := srv.sshOpen(ctx, nil, coreParams(host, port, user, password, func(p *SshOpenParams) {
			p.Server = "sbx"
			p.Host, p.User, p.Password = "", "", "" // everything comes from the registry
		}))
		if err != nil {
			t.Fatalf("open via the registry: %v", err)
		}
		defer srv.sshClose(ctx, nil, SessionParams{SessionID: opened.SessionID})
		if r := e2eRun(t, srv, opened.SessionID, "echo VIA_REGISTRY"); !strings.Contains(r.Output, "VIA_REGISTRY") {
			t.Fatalf("registry session unusable: %q", r.Output)
		}
	})

	// ── the audit trail records what ran ───────────────────────────────────
	t.Run("audit_log", func(t *testing.T) {
		id := open(t, nil)
		defer srv.sshClose(ctx, nil, SessionParams{SessionID: id})
		e2eRun(t, srv, id, "echo AUDIT_ME")
		text, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("audit log: %v", err)
		}
		if !strings.Contains(string(text), "ssh_shell") || !strings.Contains(string(text), "AUDIT_ME") {
			t.Fatalf("audit log missing the command: %s", tailStr(string(text), 400))
		}
		if strings.Contains(string(text), password) {
			t.Fatal("audit log leaked the password")
		}
	})
}

func intPtr(v int) *int { return &v }
