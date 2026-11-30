// End-to-end test for the integrity/diagnosis layer against a REAL sshd
// (OpenSSH + a real bash), as opposed to the in-process fake shell used by the
// unit tests. Covers exactly what the unit tests cannot: atomic publish on a
// real filesystem, sha256 via the remote toolchain, timeout-to-task promotion
// with a real process, line paging of real command output, and reconnect after
// a shell exits.
//
// Run with: SPM_E2E=1 go test -run TestE2EIntegrity -v .
//
// Target selection: SPM_E2E_HOST/SPM_E2E_PORT (+ SPM_E2E_USER,
// SPM_E2E_PASSWORD) drives an already-running sshd — use this when the test
// process cannot reach a docker API. Otherwise a container is started.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// e2eSSHD returns a reachable sshd, either external or container-backed.
func e2eSSHD(t *testing.T) (host string, port int, user, password string) {
	t.Helper()
	if os.Getenv("SPM_E2E") != "1" {
		t.Skip("set SPM_E2E=1 to enable")
	}
	if h := os.Getenv("SPM_E2E_HOST"); h != "" {
		p, err := strconv.Atoi(os.Getenv("SPM_E2E_PORT"))
		if err != nil {
			t.Fatalf("SPM_E2E_HOST is set but SPM_E2E_PORT=%q is not a port: %v", os.Getenv("SPM_E2E_PORT"), err)
		}
		return h, p, envOr("SPM_E2E_USER", "test"), envOr("SPM_E2E_PASSWORD", "testpass")
	}
	if !dockerOK() {
		t.Skip("docker unavailable and SPM_E2E_HOST is unset")
	}
	c, p := startContainer(t)
	t.Cleanup(c.cleanup)
	return "127.0.0.1", p, "test", "testpass"
}

// e2eSession opens one session for the whole test and registers it.
func e2eSession(t *testing.T, srv *Server, host string, port int, user, password string) string {
	t.Helper()
	p := port
	_, out, err := srv.sshOpen(context.Background(), nil, SshOpenParams{
		Host: host, Port: &p, User: user, Password: password,
		HostKeyPolicy: "off", UseAgent: boolPtr(false), UseSSHConfig: boolPtr(false),
	})
	if err != nil {
		t.Fatalf("ssh_open: %v", err)
	}
	if out.SessionID == "" {
		t.Fatalf("ssh_open returned no session: %+v", out)
	}
	return out.SessionID
}

func sha256Bytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestE2EIntegrity(t *testing.T) {
	host, port, user, password := e2eSSHD(t)
	ctx := context.Background()
	srv := NewServer(&SessionManager{}, NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl")), 16)
	id := e2eSession(t, srv, host, port, user, password)
	defer srv.sshClose(ctx, nil, SessionParams{SessionID: id})
	// The target may be a long-lived container: start from a clean slate so
	// the read-before-write guard is not tripped by a previous run's files.
	e2eRun(t, srv, id, "rm -f /tmp/deploy.bin /tmp/guarded.conf /tmp/.deploy.bin.spm-part* /tmp/.guarded.conf.spm-part*")

	// ── 1. a multi-megabyte upload is published atomically and proven ──────
	t.Run("upload_atomic_verified", func(t *testing.T) {
		payload := make([]byte, 6<<20)
		for i := range payload {
			payload[i] = byte(i * 7 % 251)
		}
		local := filepath.Join(t.TempDir(), "deploy.bin")
		if err := os.WriteFile(local, payload, 0o644); err != nil {
			t.Fatal(err)
		}
		_, out, err := srv.sshUpload(ctx, nil, TransferParams{
			SessionID: id, LocalPath: local, RemotePath: "/tmp/deploy.bin", Verify: "sha256",
		})
		if err != nil {
			t.Fatalf("upload: %v", err)
		}
		if out.Bytes != int64(len(payload)) || out.RemoteSize != int64(len(payload)) {
			t.Fatalf("byte accounting: %+v", out)
		}
		if !out.Verified || out.Verify != "sha256" {
			t.Fatalf("expected sha256 verification, got %+v", out)
		}
		if !out.Atomic {
			t.Fatalf("OpenSSH sftp-server supports posix-rename; publish should be atomic: %+v", out)
		}
		// Independent proof: the remote file hashes the same, and no temp file
		// survives.
		res := e2eRun(t, srv, id, "sha256sum /tmp/deploy.bin | cut -d' ' -f1")
		if got := strings.TrimSpace(res.Output); got != sha256Bytes(payload) {
			t.Fatalf("remote sha256 mismatch:\n got %s\nwant %s", got, sha256Bytes(payload))
		}
		leftovers := e2eRun(t, srv, id, "ls -a /tmp | grep -c spm-part || true")
		if strings.TrimSpace(leftovers.Output) != "0" {
			t.Fatalf("temp files left behind: %q", leftovers.Output)
		}
		// And it round-trips back byte for byte.
		back := filepath.Join(t.TempDir(), "back.bin")
		if _, _, err := srv.sshDownload(ctx, nil, TransferParams{
			SessionID: id, LocalPath: back, RemotePath: "/tmp/deploy.bin", Verify: "sha256",
		}); err != nil {
			t.Fatalf("download: %v", err)
		}
		got, err := os.ReadFile(back)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(payload) || sha256Bytes(got) != sha256Bytes(payload) {
			t.Fatalf("round trip changed the file: %d bytes", len(got))
		}
	})

	// ── 2. redeploying over our own upload is not blocked by the guard ─────
	t.Run("redeploy_needs_no_reread", func(t *testing.T) {
		local := filepath.Join(t.TempDir(), "v2.bin")
		if err := os.WriteFile(local, []byte("version-two-fixed"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, out, err := srv.sshUpload(ctx, nil, TransferParams{
			SessionID: id, LocalPath: local, RemotePath: "/tmp/deploy.bin",
		})
		if err != nil {
			t.Fatalf("redeploy: %v", err)
		}
		if !out.Verified {
			t.Fatalf("redeploy unverified: %+v", out)
		}
		res := e2eRun(t, srv, id, "cat /tmp/deploy.bin")
		if strings.TrimSpace(res.Output) != "version-two-fixed" {
			t.Fatalf("content after redeploy: %q", res.Output)
		}
	})

	// ── 3. the read-before-write guard still protects foreign changes ──────
	t.Run("guard_still_blocks_foreign_change", func(t *testing.T) {
		if _, _, err := srv.fileWrite(ctx, nil, FileWriteParams{
			SessionID: id, Path: "/tmp/guarded.conf", Content: "a=1\n", Mode: "overwrite",
		}); err != nil {
			t.Fatalf("seed: %v", err)
		}
		e2eRun(t, srv, id, "echo 'b=2' >> /tmp/guarded.conf") // someone else touched it
		local := filepath.Join(t.TempDir(), "guarded.conf")
		if err := os.WriteFile(local, []byte("c=3\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, _, err := srv.sshUpload(ctx, nil, TransferParams{
			SessionID: id, LocalPath: local, RemotePath: "/tmp/guarded.conf",
		})
		mustErrContains(t, err, "file_read", "guard after a foreign change")
	})

	// ── 4. a command that outlives its timeout is promoted, not lost ───────
	t.Run("timeout_promotes_to_task", func(t *testing.T) {
		// Longer than shellLockWait (3s), so the "busy" path is actually
		// exercised instead of the caller politely waiting for the command.
		_, out, err := srv.sshShell(ctx, nil, SshShellParams{
			SessionID: id, Command: "sleep 6; echo PROMOTED_OK", TimeoutMS: 700,
		})
		if err != nil {
			t.Fatalf("ssh_shell: %v", err)
		}
		if !out.TimedOut || out.TaskID == "" {
			t.Fatalf("expected promotion, got %+v", out)
		}
		// The promoted command owns the shell: a second command must be told
		// so instead of typing into the running process.
		start := time.Now()
		_, _, busyErr := srv.sshShell(ctx, nil, SshShellParams{SessionID: id, Command: "echo SECOND"})
		if busyErr == nil {
			t.Fatal("expected E_SHELL_BUSY while the promoted command runs")
		}
		if !strings.Contains(busyErr.Error(), CodeShellBusy) {
			t.Fatalf("expected %s, got: %v", CodeShellBusy, busyErr)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("busy check took %s; it must be bounded by shellLockWait", elapsed)
		}
		// The task completes with the real output and exit code.
		_, st, err := srv.sshTaskStatus(ctx, nil, SshTaskStatusParams{TaskID: out.TaskID, WaitMS: 20000})
		if err != nil {
			t.Fatalf("task status: %v", err)
		}
		if st.Status != "done" {
			t.Fatalf("task status=%q err=%q", st.Status, st.Error)
		}
		if !strings.Contains(st.Output, "PROMOTED_OK") {
			t.Fatalf("promoted output lost: %q", st.Output)
		}
		if st.ExitCode == nil || *st.ExitCode != 0 {
			t.Fatalf("exit code: %+v", st)
		}
		// And the shell is usable again.
		if got := e2eRun(t, srv, id, "echo THIRD").Output; !strings.Contains(got, "THIRD") {
			t.Fatalf("shell not usable after the task: %q", got)
		}
	})

	// ── 5. line paging over real command output ────────────────────────────
	t.Run("read_stream_whole_lines", func(t *testing.T) {
		t0 := time.Now()
		run := e2eRun(t, srv, id, "seq 1 3000")
		t.Logf("seq: %s timed_out=%v truncated=%v offsets %d..%d",
			time.Since(t0).Round(time.Millisecond), run.TimedOut, run.Truncated, run.OutputStartOffset, run.StreamOffset)
		off := run.OutputStartOffset
		seen := 0
		pages := 0
		for off < run.StreamOffset {
			_, page, err := srv.sshReadStream(ctx, nil, SshReadStreamParams{
				SessionID: id, FromOffset: &off, MaxLines: 100,
			})
			if err != nil {
				t.Fatalf("read_stream: %v", err)
			}
			if page.Mode != "lines" {
				t.Fatalf("mode=%q", page.Mode)
			}
			if page.Content != "" && !strings.HasSuffix(page.Content, "\n") && !page.Partial {
				t.Fatalf("page does not end on a line boundary: %q", tailStr(page.Content, 40))
			}
			for _, ln := range strings.Split(strings.TrimRight(page.Content, "\r\n"), "\n") {
				ln = strings.TrimSpace(ln)
				if ln == "" {
					continue
				}
				// The buffered tail may be a prompt fragment: it is returned
				// flagged as partial rather than stalling the cursor.
				if page.Partial && !isAllDigits(ln) {
					continue
				}
				want := fmt.Sprint(seen + 1)
				if ln != want {
					t.Fatalf("line sequence broken: got %q want %q (page %d)", ln, want, pages)
				}
				seen++
			}
			if page.NextOffset <= off {
				t.Fatalf("cursor did not advance: %d -> %d (stream end %d, lines %d, content %q)",
					off, page.NextOffset, run.StreamOffset, page.Lines, page.Content)
			}
			off = page.NextOffset
			pages++
			if pages > 200 {
				t.Fatal("pagination does not terminate")
			}
		}
		if seen < 3000 {
			t.Fatalf("only %d of 3000 lines paged", seen)
		}
	})

	// ── 6. the ladder works against a live session and a fresh connect ─────
	t.Run("diagnose", func(t *testing.T) {
		_, live, err := srv.sshDiagnose(ctx, nil, SshDiagnoseParams{SessionID: id})
		if err != nil {
			t.Fatalf("session diagnose: %v", err)
		}
		for _, l := range live.Layers {
			if l.Status == probeFail {
				t.Fatalf("live session layer %s failed: %s", l.Layer, l.Detail)
			}
		}
		if !strings.Contains(live.Verdict, "healthy") {
			t.Fatalf("live verdict: %q", live.Verdict)
		}
		p := port
		_, ladder, err := srv.sshDiagnose(ctx, nil, SshDiagnoseParams{
			Host: host, Port: &p, User: user, Password: password,
			HostKeyPolicy: "off", UseSSHConfig: boolPtr(false), Attempts: 2,
		})
		if err != nil {
			t.Fatalf("ladder: %v", err)
		}
		seen := map[string]bool{}
		for _, l := range ladder.Layers {
			if l.Status == probeFail {
				t.Fatalf("layer %s failed: %s", l.Layer, l.Detail)
			}
			seen[l.Layer] = true
		}
		for _, want := range []string{"dns", "tcp", "banner", "auth", "shell"} {
			if !seen[want] {
				t.Fatalf("ladder missing %s: %+v", want, ladder.Layers)
			}
		}
		if ladder.VerdictCode != "" {
			t.Fatalf("healthy ladder should carry no failure code: %s", ladder.VerdictCode)
		}
	})

	// ── 7. a dead shell can be re-established under the same identity ──────
	t.Run("reconnect_after_exit", func(t *testing.T) {
		// Kill the persistent shell from the inside, the way a crash looks.
		_, _, _ = srv.sshType(ctx, nil, SshTypeParams{SessionID: id, Text: "exit\n"})
		deadline := time.Now().Add(10 * time.Second)
		for {
			if err := srv.sessions.Find(id).CheckAlive(); err != nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("shell did not die after `exit`")
			}
			time.Sleep(100 * time.Millisecond)
		}
		_, back, err := srv.sshReconnect(ctx, nil, SessionParams{SessionID: id})
		if err != nil {
			t.Fatalf("reconnect: %v", err)
		}
		if back.SessionID != id {
			t.Fatalf("session id changed: %q -> %q", id, back.SessionID)
		}
		if !strings.Contains(back.Note, "previous shell was lost") {
			t.Fatalf("note should state what was lost: %q", back.Note)
		}
		if got := e2eRun(t, srv, id, "echo BACK").Output; !strings.Contains(got, "BACK") {
			t.Fatalf("reconnected session unusable: %q", got)
		}
	})
}

func tailStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
