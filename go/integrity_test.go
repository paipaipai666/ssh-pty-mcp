// Tests for the integrity/diagnosis layer: transfers publish atomically and
// verify themselves, a dead transport is detected and explained, a long
// command is promoted instead of lost, and the probe ladder names the layer
// that broke.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newToolFixture opens a session against the in-process SSH server and returns
// (server, tool layer, session). The server handle is exposed so a test can
// arm fault injection before the SFTP subsystem is created.
func newToolFixture(t *testing.T) (*testSSHServer, *Server, *Session) {
	t.Helper()
	ts := newTestSSHServer(t, map[string]string{"u": "pw"}, "", "", 0)
	o, err := dialTestServer(t, ts.port(), "u", "pw", nil)
	if err != nil {
		ts.close()
		t.Fatalf("dial: %v", err)
	}
	mgr := &SessionManager{}
	mgr.Insert(o.Session)
	srv := NewServer(mgr, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)
	t.Cleanup(func() {
		o.Session.Close()
		ts.close()
	})
	return ts, srv, o.Session
}

// localFile writes content to a temp file and returns its path.
func localFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUploadPublishesAtomicallyAndVerifies(t *testing.T) {
	_, srv, s := newToolFixture(t)
	payload := strings.Repeat("payload-", 1024) // 8 KiB, larger than one SFTP packet
	src := localFile(t, "app.bin", payload)

	_, out, err := srv.sshUpload(context.Background(), nil, TransferParams{
		SessionID: s.ID, LocalPath: src, RemotePath: "/app.bin",
	})
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if out.Bytes != int64(len(payload)) {
		t.Fatalf("bytes=%d want %d", out.Bytes, len(payload))
	}
	if !out.Verified || out.Verify != "size" {
		t.Fatalf("not verified: %+v", out)
	}
	if !out.Atomic {
		t.Fatalf("publish was not atomic: %+v", out)
	}
	if out.RemoteSize != int64(len(payload)) {
		t.Fatalf("remote_size=%d", out.RemoteSize)
	}
	if _, got, err := srv.fileRead(context.Background(), nil, FileReadParams{SessionID: s.ID, Path: "/app.bin"}); err != nil {
		t.Fatalf("read back: %v", err)
	} else if got.Content != payload {
		t.Fatalf("content mismatch: got %d bytes", len(got.Content))
	}
	// No temp file may survive a successful publish.
	_, list, err := srv.fileList(context.Background(), nil, FileListParams{SessionID: s.ID, Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list.Entries {
		if strings.Contains(e.Name, "spm-part") {
			t.Fatalf("temp file left behind: %q", e.Name)
		}
	}
}

// A transfer that dies mid-flight must not damage the file it was replacing.
// This is the exact failure shape reported from the field: "it looked like it
// worked" while the destination had been truncated.
//
// The staged bytes are the raw material for a resume: a dropped connection
// must not throw away the part of the file that already landed.
func TestUploadFailureKeepsDestinationIntactAndStagesResume(t *testing.T) {
	// One write at a time makes the failure point deterministic: the first
	// packet is acknowledged in full, the second dies mid-packet. One attempt
	// because this test asserts what a single failure leaves behind.
	oldWorkers, oldAttempts := uploadWorkers, transferAttempts
	uploadWorkers, transferAttempts = 1, 1
	defer func() { uploadWorkers, transferAttempts = oldWorkers, oldAttempts }()

	ts, srv, s := newToolFixture(t)
	if _, _, err := srv.fileWrite(context.Background(), nil, FileWriteParams{
		SessionID: s.ID, Path: "/app.bin", Content: "the-working-binary", Mode: "overwrite",
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// The guard wants the destination read before it is overwritten: this is
	// the normal pre-deploy flow.
	if _, _, err := srv.fileRead(context.Background(), nil, FileReadParams{SessionID: s.ID, Path: "/app.bin"}); err != nil {
		t.Fatalf("read seed: %v", err)
	}
	// Arm the fault AFTER the seed: the first 32 KiB packet lands, the second
	// dies a few bytes in.
	ts.sftpWriteFailAfter.Store(uploadPacket + 4096)
	src := localFile(t, "app.bin", strings.Repeat("new-payload-", 8192)) // 96 KiB

	_, out, err := srv.sshUpload(context.Background(), nil, TransferParams{
		SessionID: s.ID, LocalPath: src, RemotePath: "/app.bin",
	})
	if err == nil {
		t.Fatalf("upload should have failed, got %+v", out)
	}
	uploadErr := err
	if !strings.Contains(uploadErr.Error(), "untouched") && !strings.Contains(uploadErr.Error(), "not touched") {
		t.Fatalf("error should say the destination is untouched: %v", uploadErr)
	}
	// The original file is still there, byte for byte.
	_, fr, readErr := srv.fileRead(context.Background(), nil, FileReadParams{SessionID: s.ID, Path: "/app.bin"})
	if readErr != nil {
		t.Fatalf("destination is gone: %v", readErr)
	}
	if fr.Content != "the-working-binary" {
		t.Fatalf("destination was damaged: %q", fr.Content)
	}
	// The partial data is KEPT, at a name the next attempt can find again, and
	// the error says how to use it.
	_, list, err := srv.fileList(context.Background(), nil, FileListParams{SessionID: s.ID, Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	var staged FileListEntry
	found := false
	for _, e := range list.Entries {
		if e.Name == ".app.bin.spm-part" {
			staged, found = e, true
		}
	}
	if !found || staged.Name != ".app.bin.spm-part" {
		t.Fatalf("staged transfer should survive at a resumable name, got %+v (entries %+v)", staged, list.Entries)
	}
	// Exactly the prefix the server acknowledged, nothing invented: a packet
	// that died mid-write is not part of the resumable prefix.
	if staged.Size != uploadPacket {
		t.Fatalf("staged size=%d, want one acknowledged packet (%d)", staged.Size, uploadPacket)
	}
	if !strings.Contains(uploadErr.Error(), staged.Name) {
		t.Fatalf("error should name the staged copy %q: %v", staged.Name, uploadErr)
	}
	if !strings.Contains(uploadErr.Error(), fmt.Sprint(staged.Size)) {
		t.Fatalf("error should say how much is staged: %v", uploadErr)
	}
	if !strings.Contains(strings.ToLower(uploadErr.Error()), "resume") {
		t.Fatalf("error should say the transfer can be resumed: %v", uploadErr)
	}
}

// Each retry runs with a narrower pipeline: a full window is what a fragile
// server or link chokes on first.
func TestRetryWorkersNarrowsThePipeline(t *testing.T) {
	old := uploadWorkers
	uploadWorkers = 64
	defer func() { uploadWorkers = old }()

	if got := retryWorkers(1); got != 64 {
		t.Fatalf("first attempt workers=%d, want 64", got)
	}
	if got := retryWorkers(2); got != 16 {
		t.Fatalf("second attempt workers=%d, want 16", got)
	}
	if got := retryWorkers(3); got != 4 {
		t.Fatalf("third attempt workers=%d, want 4", got)
	}
	if got := retryWorkers(9); got != 1 {
		t.Fatalf("workers must never drop below one, got %d", got)
	}
}

// Backoff doubles and starts at the configured delay, so a retry against a
// struggling server does not hammer it.
func TestRetryBackoffDoubles(t *testing.T) {
	old := transferRetryDelay
	transferRetryDelay = 100 * time.Millisecond
	defer func() { transferRetryDelay = old }()

	want := map[int]time.Duration{1: 0, 2: 100 * time.Millisecond, 3: 200 * time.Millisecond, 4: 400 * time.Millisecond}
	for attempt, wantDelay := range want {
		if got := retryBackoff(attempt); got != wantDelay {
			t.Fatalf("attempt %d backoff=%s, want %s", attempt, got, wantDelay)
		}
	}
}

// A transport that drops once must not surface as a failed tool call: the
// attempt resumes from its acknowledged prefix, so the caller (and the agent
// driving it) never sees the interruption.
func TestUploadRetriesOnceAndResumesWithinOneCall(t *testing.T) {
	oldWorkers, oldDelay := uploadWorkers, transferRetryDelay
	uploadWorkers, transferRetryDelay = 1, 10*time.Millisecond
	defer func() { uploadWorkers, transferRetryDelay = oldWorkers, oldDelay }()

	ts, srv, s := newToolFixture(t)
	payload := strings.Repeat("retry-me-", 4096) // 40 KiB
	src := localFile(t, "app.bin", payload)

	// The fault lands on the first attempt only: the handle budget is spent.
	ts.sftpWriteFailAfter.Store(uploadPacket + 4096)
	ts.sftpFailHandles.Store(1)

	_, out, err := srv.sshUpload(context.Background(), nil, TransferParams{
		SessionID: s.ID, LocalPath: src, RemotePath: "/app.bin",
	})
	if err != nil {
		t.Fatalf("a single drop should be retried inside the call: %v", err)
	}
	if out.Attempts != 2 {
		t.Fatalf("attempts=%d, want 2", out.Attempts)
	}
	if out.ResumedFrom != uploadPacket {
		t.Fatalf("resumed_from=%d, want %d", out.ResumedFrom, uploadPacket)
	}
	if !out.Verified || out.Bytes != int64(len(payload)) {
		t.Fatalf("bad result: %+v", out)
	}
	_, fr, err := srv.fileRead(context.Background(), nil, FileReadParams{SessionID: s.ID, Path: "/app.bin"})
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if fr.Content != payload {
		t.Fatalf("published content is not the source: %d bytes", len(fr.Content))
	}
}

// The point of keeping the staged bytes: a retry continues from where the
// connection died instead of pushing the whole file again. The re-sent bytes
// are what a bad link punishes, so the test measures them.
func TestUploadResumesFromStagedBytes(t *testing.T) {
	// Resume here is driven by the caller retrying, not by an in-call retry.
	oldWorkers, oldAttempts := uploadWorkers, transferAttempts
	uploadWorkers, transferAttempts = 1, 1
	defer func() { uploadWorkers, transferAttempts = oldWorkers, oldAttempts }()

	ts, srv, s := newToolFixture(t)
	payload := strings.Repeat("resume-me-", 4096) // 40 KiB: several SFTP packets
	src := localFile(t, "app.bin", payload)

	ts.sftpWriteFailAfter.Store(32768 + 4096)
	_, _, firstErr := srv.sshUpload(context.Background(), nil, TransferParams{
		SessionID: s.ID, LocalPath: src, RemotePath: "/app.bin",
	})
	if firstErr == nil {
		t.Fatal("first attempt should have failed")
	}
	t.Logf("first attempt: %v", firstErr)
	firstStored := ts.sftpBytesStored.Load()
	if firstStored < 4096 || firstStored >= int64(len(payload)) {
		t.Fatalf("first attempt stored %d bytes, want a partial prefix", firstStored)
	}

	// The link is healthy again; the retry must ship only the tail.
	ts.sftpWriteFailAfter.Store(0)
	ts.sftpBytesStored.Store(0)
	_, out, err := srv.sshUpload(context.Background(), nil, TransferParams{
		SessionID: s.ID, LocalPath: src, RemotePath: "/app.bin",
	})
	if err != nil {
		t.Fatalf("resumed upload: %v", err)
	}
	if out.ResumedFrom < 4096 || out.ResumedFrom > firstStored {
		t.Fatalf("resumed_from=%d, want a real prefix of the %d bytes staged", out.ResumedFrom, firstStored)
	}
	if out.Bytes != int64(len(payload)) || !out.Verified {
		t.Fatalf("bad result: %+v", out)
	}
	if got, want := ts.sftpBytesStored.Load(), int64(len(payload))-out.ResumedFrom; got != want {
		t.Fatalf("retry stored %d bytes, want %d: it re-sent the prefix instead of resuming", got, want)
	}
	_, fr, err := srv.fileRead(context.Background(), nil, FileReadParams{SessionID: s.ID, Path: "/app.bin"})
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if fr.Content != payload {
		t.Fatalf("published content is not the source: %d bytes", len(fr.Content))
	}
	// A finished transfer leaves neither staging file nor marker behind.
	_, list, err := srv.fileList(context.Background(), nil, FileListParams{SessionID: s.ID, Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list.Entries {
		if strings.Contains(e.Name, "spm-part") {
			t.Fatalf("staging leftover after a completed resume: %q", e.Name)
		}
	}
}

// Staged bytes belong to the file that produced them. A different local file
// (same length, identical prefix) must restart from zero instead of splicing
// its predecessor's tail into the published copy.
func TestUploadDoesNotSpliceAnotherFilesStagedBytes(t *testing.T) {
	// The caller retries; this checks the merge rule across attempts.
	oldWorkers, oldAttempts := uploadWorkers, transferAttempts
	uploadWorkers, transferAttempts = 1, 1
	defer func() { uploadWorkers, transferAttempts = oldWorkers, oldAttempts }()

	ts, srv, s := newToolFixture(t)
	first := strings.Repeat("A", 4096) + strings.Repeat("x", 36864)
	second := strings.Repeat("A", 4096) + strings.Repeat("y", 36864)
	srcA := localFile(t, "a.bin", first)

	ts.sftpWriteFailAfter.Store(32768 + 4096)
	if _, _, err := srv.sshUpload(context.Background(), nil, TransferParams{
		SessionID: s.ID, LocalPath: srcA, RemotePath: "/app.bin",
	}); err == nil {
		t.Fatal("first attempt should have failed")
	}
	ts.sftpWriteFailAfter.Store(0)

	srcB := localFile(t, "b.bin", second)
	_, out, err := srv.sshUpload(context.Background(), nil, TransferParams{
		SessionID: s.ID, LocalPath: srcB, RemotePath: "/app.bin",
	})
	if err != nil {
		t.Fatalf("second upload: %v", err)
	}
	if out.ResumedFrom != 0 {
		t.Fatalf("resumed_from=%d: staged bytes from another file were spliced in", out.ResumedFrom)
	}
	_, fr, err := srv.fileRead(context.Background(), nil, FileReadParams{SessionID: s.ID, Path: "/app.bin"})
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if fr.Content != second {
		t.Fatalf("published content is not the second file (first %q)", fr.Content[:64])
	}
}

// A retry after a failed deploy must not be locked out by the read-before-write
// guard: our own transfer counts as known content.
func TestUploadTwiceNeedsNoReRead(t *testing.T) {
	_, srv, s := newToolFixture(t)
	src := localFile(t, "app.bin", "v1")
	if _, _, err := srv.sshUpload(context.Background(), nil, TransferParams{SessionID: s.ID, LocalPath: src, RemotePath: "/app.bin"}); err != nil {
		t.Fatalf("first upload: %v", err)
	}
	src2 := localFile(t, "app2.bin", "v2-fixed")
	_, out, err := srv.sshUpload(context.Background(), nil, TransferParams{SessionID: s.ID, LocalPath: src2, RemotePath: "/app.bin"})
	if err != nil {
		t.Fatalf("re-upload was blocked: %v", err)
	}
	if !out.Verified {
		t.Fatalf("re-upload unverified: %+v", out)
	}
	if _, fr, _ := srv.fileRead(context.Background(), nil, FileReadParams{SessionID: s.ID, Path: "/app.bin"}); fr.Content != "v2-fixed" {
		t.Fatalf("content=%q", fr.Content)
	}
}

func TestDownloadLandsAtomicallyAndVerifies(t *testing.T) {
	_, srv, s := newToolFixture(t)
	payload := strings.Repeat("0123456789", 500)
	if _, _, err := srv.fileWrite(context.Background(), nil, FileWriteParams{
		SessionID: s.ID, Path: "/data.txt", Content: payload, Mode: "overwrite",
	}); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "data.txt")
	// Pre-existing local file with "precious" content: a good download
	// replaces it, a bad one must not.
	if err := os.WriteFile(dst, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, out, err := srv.sshDownload(context.Background(), nil, TransferParams{
		SessionID: s.ID, LocalPath: dst, RemotePath: "/data.txt",
	})
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if !out.Verified || out.Bytes != int64(len(payload)) {
		t.Fatalf("%+v", out)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != payload {
		t.Fatalf("local content mismatch: %d bytes", len(got))
	}
	// The temp sibling is gone.
	entries, err := os.ReadDir(filepath.Dir(dst))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "spm-part") {
			t.Fatalf("temp file left behind: %q", e.Name())
		}
	}
}

func TestReadStreamLineMode(t *testing.T) {
	_, srv, s := newToolFixture(t)
	// Anchor at the current end so the probe chatter from the shell handshake
	// does not blur the offsets under test.
	anchor := s.Shared.EndOffset()
	s.Shared.Feed([]byte("noise-tail\r\nline2\r\nline3\r\nline4\r\n"))

	// Byte cursor placed mid-line: line mode must snap forward, never cut.
	mid := anchor + 3
	_, page, err := srv.sshReadStream(context.Background(), nil, SshReadStreamParams{
		SessionID: s.ID, FromOffset: &mid, MaxLines: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if page.Mode != "lines" {
		t.Fatalf("mode=%q", page.Mode)
	}
	if page.Content != "line2\r\nline3\r\n" {
		t.Fatalf("did not snap to the next whole line: %q", page.Content)
	}
	if page.Lines != 2 {
		t.Fatalf("lines=%d content=%q", page.Lines, page.Content)
	}

	// Continue from the returned cursor: the two lines already returned are
	// gone, and nothing is duplicated.
	_, next, err := srv.sshReadStream(context.Background(), nil, SshReadStreamParams{
		SessionID: s.ID, FromLine: &page.NextLine, MaxLines: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(next.Content, "line2") || strings.Contains(next.Content, "line3") {
		t.Fatalf("cursor repeated an already-returned line: %q", next.Content)
	}
	if !strings.Contains(next.Content, "line4") {
		t.Fatalf("cursor skipped a line: %q", next.Content)
	}

	// Byte mode still returns raw bytes and an exact offset.
	_, bytesPage, err := srv.sshReadStream(context.Background(), nil, SshReadStreamParams{
		SessionID: s.ID, FromOffset: &anchor, MaxBytes: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if bytesPage.Mode != "bytes" || bytesPage.Content != "noise" || bytesPage.NextOffset != anchor+5 {
		t.Fatalf("byte mode regressed: %+v", bytesPage)
	}
	// An offset exactly on a line start must not skip that line.
	line2 := anchor + int64(len("noise-tail\r\n"))
	_, exact, err := srv.sshReadStream(context.Background(), nil, SshReadStreamParams{
		SessionID: s.ID, FromOffset: &line2, MaxLines: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if exact.Content != "line2\r\n" {
		t.Fatalf("line-start cursor skipped a line: %q", exact.Content)
	}
}

// A link that goes silent (no error, no data) must be detected by the progress
// watchdog — the fixed 30s wall clock used to kill healthy transfers and then
// report a truncated file as done.
func TestUploadStallIsReportedAndDestinationIntact(t *testing.T) {
	// One stalled attempt is the subject of this test, not the retry policy.
	old, oldAttempts := transferIdle, transferAttempts
	transferIdle, transferAttempts = 150*time.Millisecond, 1
	defer func() { transferIdle, transferAttempts = old, oldAttempts }()

	ts, srv, s := newToolFixture(t)
	if _, _, err := srv.fileWrite(context.Background(), nil, FileWriteParams{
		SessionID: s.ID, Path: "/app.bin", Content: "the-working-binary", Mode: "overwrite",
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, _, err := srv.fileRead(context.Background(), nil, FileReadParams{SessionID: s.ID, Path: "/app.bin"}); err != nil {
		t.Fatalf("read seed: %v", err)
	}
	// Arm a 2s silence on the first upload write.
	ts.sftpWriteStall.Store(int64(2 * time.Second))
	src := localFile(t, "app.bin", strings.Repeat("new-payload-", 2048))

	start := time.Now()
	_, _, err := srv.sshUpload(context.Background(), nil, TransferParams{
		SessionID: s.ID, LocalPath: src, RemotePath: "/app.bin",
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("a silent link must not be reported as success")
	}
	if !strings.Contains(err.Error(), CodeStalled) {
		t.Fatalf("expected %s, got: %v", CodeStalled, err)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("watchdog waited %s; it should fire on the idle window (150ms), not the stall (2s)", elapsed)
	}
	if !strings.Contains(err.Error(), "NOT touched") {
		t.Fatalf("error should promise the destination is intact: %v", err)
	}
	_, fr, err := srv.fileRead(context.Background(), nil, FileReadParams{SessionID: s.ID, Path: "/app.bin"})
	if err != nil {
		t.Fatalf("destination is gone: %v", err)
	}
	if fr.Content != "the-working-binary" {
		t.Fatalf("destination was damaged: %q", fr.Content)
	}
}

// The wall-clock ceiling must scale with the file. It used to flatten to one
// hour for anything above ~55 MiB, which killed a healthy 100 MiB upload on a
// slow link mid-file and then blamed the transfer ("exceeded its ceiling").
func TestTransferCeilingScalesWithSize(t *testing.T) {
	if got := transferTotal(100 << 20); got < 3*time.Hour {
		t.Fatalf("100 MiB ceiling is %s; it must scale with size, not flatten at an hour", got)
	}
	if small, big := transferTotal(100<<20), transferTotal(200<<20); big <= small {
		t.Fatalf("ceiling must grow with size: %s at 100 MiB vs %s at 200 MiB", small, big)
	}
	if got := transferTotal(0); got < time.Minute {
		t.Fatalf("an empty transfer still needs a usable ceiling, got %s", got)
	}
	// A pathological trickle must stay bounded rather than run forever.
	if got := transferTotal(1 << 40); got > 7*24*time.Hour {
		t.Fatalf("1 TiB ceiling %s is not bounded", got)
	}
}

// A quiet command emits nothing, so the runner's wait only ends on its own
// timeout — which used to be the whole task timeout. Cancellation has to wake
// that wait, or the shell stays locked after a cancel.
func TestCancelledWaitDoesNotSleepOutItsTimeout(t *testing.T) {
	s := NewShared(24, 80)
	cancel := make(chan struct{})
	done := make(chan struct{})
	go func() {
		waitNotifyOrCancel(s, 30*time.Second, cancel)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	close(cancel)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a cancelled wait kept sleeping until its full timeout")
	}
}

// Cancelling a task must reach its runner. The runner (not the canceller) owns
// the interrupt: only it knows the marker token whose scaffold a ^C destroys, so
// only it can re-arm the shell and free the lock. This pins that handoff.
func TestTaskCancelSignalsTheRunner(t *testing.T) {
	srv := NewServer(&SessionManager{}, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)
	taskID, entry := srv.addTask("sX")

	seen := make(chan struct{})
	go func() {
		<-entry.cancel
		close(seen)
	}()

	_, out, err := srv.sshTaskCancel(context.Background(), nil, SshTaskCancelParams{TaskID: taskID})
	if err != nil || !out.Cancelled {
		t.Fatalf("cancel accepted: %+v %v", out, err)
	}
	select {
	case <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("the runner was never told to interrupt the command")
	}
	// Cancelling twice must be harmless and must not report a second cancel.
	_, again, err := srv.sshTaskCancel(context.Background(), nil, SshTaskCancelParams{TaskID: taskID})
	if err != nil || again.Cancelled {
		t.Fatalf("second cancel should be a no-op: %+v %v", again, err)
	}
}

// A command that outlives its timeout is tracked to completion instead of being
// abandoned: the tracker owns the shell lock and fills in the task's result.
func TestAdoptedTaskTracksToCompletion(t *testing.T) {
	s := &Session{ID: "sX", Shell: ShellPosix, Shared: NewShared(24, 80)}
	s.ioMu.Lock() // the promoted runner hand the lock over already held

	srv := NewServer(&SessionManager{}, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)
	taskID, entry := srv.addTask(s.ID)
	tok := "abc12345"
	go srv.trackAdoptedTask(s, entry, tok, 0, 65536, true)

	// The command runs; its end marker arrives late.
	s.Shared.Feed([]byte("building...\r\n... done\r\n__SPM_" + tok + "_0__\r\n"))
	entry.mu.Lock()
	done := entry.done
	entry.mu.Unlock()
	if !done {
		// Give the tracker a moment if the feed raced the first poll.
		deadline := time.Now().Add(2 * time.Second)
		for !done && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
			entry.mu.Lock()
			done = entry.done
			entry.mu.Unlock()
		}
	}
	if !done {
		t.Fatal("tracker never completed the task")
	}
	entry.mu.Lock()
	out, errMsg := entry.result, entry.err
	entry.mu.Unlock()
	if errMsg != "" {
		t.Fatalf("task failed: %s", errMsg)
	}
	if out == nil || out.ExitCode == nil || *out.ExitCode != 0 {
		t.Fatalf("bad result: %+v", out)
	}
	if !strings.Contains(out.Output, "building...") {
		t.Fatalf("output lost: %q", out.Output)
	}
	if strings.Contains(out.Output, "__SPM_") {
		t.Fatalf("scaffolding leaked into output: %q", out.Output)
	}
	// The shell lock must be released once the marker arrives.
	if !lockWithin(&s.ioMu, 500*time.Millisecond) {
		t.Fatal("tracker never released the shell")
	}
	s.ioMu.Unlock()

	// And the task is visible through the task list.
	_, list, err := srv.sshTaskList(context.Background(), nil, SshTaskListParams{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ts := range list.Tasks {
		if ts.TaskID == taskID && ts.Status == "done" {
			found = true
		}
	}
	if !found {
		t.Fatalf("task %s missing from the list: %+v", taskID, list.Tasks)
	}
}

// One target, one session: a second ssh_open to the same address must say so
// and name the existing session instead of silently opening another shell.
func TestOpenRefusesDuplicateTarget(t *testing.T) {
	ts := newTestSSHServer(t, map[string]string{"u": "pw"}, "", "", 0)
	defer ts.close()
	srv := NewServer(&SessionManager{}, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)
	port := ts.port()
	params := SshOpenParams{Host: "127.0.0.1", Port: &port, User: "u", Password: "pw",
		HostKeyPolicy: "off", UseAgent: boolPtr(false), UseSSHConfig: boolPtr(false)}

	_, first, err := srv.sshOpen(context.Background(), nil, params)
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	_, _, err = srv.sshOpen(context.Background(), nil, params)
	if err == nil {
		t.Fatal("expected the duplicate-target refusal")
	}
	msg := err.Error()
	if !strings.Contains(msg, "already open") || !strings.Contains(msg, first.SessionID) {
		t.Fatalf("refusal should name the existing session: %v", err)
	}
	if !strings.Contains(msg, "force=true") {
		t.Fatalf("refusal should say how to override: %v", err)
	}
	// force=true opens a second, independent shell.
	params.Force = true
	_, out, err := srv.sshOpen(context.Background(), nil, params)
	if err != nil {
		t.Fatalf("force=true should open: %v", err)
	}
	if out.SessionID == "" || out.SessionID == first.SessionID {
		t.Fatalf("expected a distinct session, got %q (first %q)", out.SessionID, first.SessionID)
	}
	// A name clash must be reported as such even while several sessions to
	// the target exist: the name check runs before the target check, so the
	// caller gets the error it can act on.
	named := params
	named.Name = "dup"
	if _, _, err := srv.sshOpen(context.Background(), nil, named); err != nil {
		t.Fatalf("naming a second session should be allowed: %v", err)
	}
	_, _, err = srv.sshOpen(context.Background(), nil, named)
	if err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("expected the name clash, got: %v", err)
	}
	if strings.Contains(err.Error(), "already open") {
		t.Fatalf("the duplicate-target refusal must not mask a name clash: %v", err)
	}
}

// A blackholed TCP path (requests accepted, never answered) must be detected
// and named, instead of leaving the session looking alive forever.
func TestKeepaliveDetectsBlackhole(t *testing.T) {
	// Swap the policy atomically: an already-open session's keepalive
	// goroutine reads it concurrently.
	restore := setKeepaliveForTest(keepaliveConfig{
		interval: 40 * time.Millisecond,
		deadline: 30 * time.Millisecond,
		maxMiss:  2,
	})
	defer restore()

	ts := newTestSSHServer(t, map[string]string{"u": "pw"}, "", "", 0)
	ts.dropGlobalRequests = true
	defer ts.close()

	o, err := dialTestServer(t, ts.port(), "u", "pw", nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer o.Session.Close()
	mgr := &SessionManager{}
	mgr.Insert(o.Session)
	srv := NewServer(mgr, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)

	deadline := time.Now().Add(3 * time.Second)
	for {
		if err := o.Session.CheckAlive(); err != nil {
			msg := err.Error()
			if !strings.Contains(msg, CodeBlackhole) {
				t.Fatalf("expected %s, got: %v", CodeBlackhole, err)
			}
			if !strings.Contains(msg, "keepalive") {
				t.Fatalf("error should name the evidence: %v", err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("keepalive never noticed the blackhole")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Every tool call now fails with the same diagnosis instead of hanging.
	_, _, err = srv.sshExec(context.Background(), nil, SshExecParams{SessionID: o.Session.ID, Command: "true"})
	if err == nil || !strings.Contains(err.Error(), CodeBlackhole) {
		t.Fatalf("tool layer should surface the blackhole: %v", err)
	}
}

// Keepalive must not kill a session that is busy transferring. On a saturated
// uplink the alive probes queue behind the payload, so a strict miss budget
// would turn a slow transfer into "connection lost" — the failure this whole
// change exists to prevent. The transfer's own progress watchdog is the right
// judge of liveness while bytes are moving.
func TestKeepaliveDefersToAnActiveTransfer(t *testing.T) {
	restore := setKeepaliveForTest(keepaliveConfig{
		interval: 40 * time.Millisecond,
		deadline: 30 * time.Millisecond,
		maxMiss:  1,
	})
	defer restore()

	ts := newTestSSHServer(t, map[string]string{"u": "pw"}, "", "", 0)
	ts.dropGlobalRequests = true // every alive probe goes unanswered
	defer ts.close()
	o, err := dialTestServer(t, ts.port(), "u", "pw", nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer o.Session.Close()

	o.Session.BeginTransfer()
	// Several death windows pass; the session must survive them all.
	time.Sleep(300 * time.Millisecond)
	if err := o.Session.CheckAlive(); err != nil {
		t.Fatalf("a keepalive killed a session mid-transfer: %v", err)
	}

	// Once the transfer ends the blackhole is named, as before.
	o.Session.EndTransfer()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if err := o.Session.CheckAlive(); err != nil {
			if !strings.Contains(err.Error(), CodeBlackhole) {
				t.Fatalf("expected %s, got: %v", CodeBlackhole, err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the blackhole was never reported after the transfer ended")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestDiagnoseLadderHealthy(t *testing.T) {
	ts := newTestSSHServer(t, map[string]string{"u": "pw"}, "", "", 0)
	defer ts.close()
	srv := NewServer(&SessionManager{}, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)
	port := ts.port()
	_, out, err := srv.sshDiagnose(context.Background(), nil, SshDiagnoseParams{
		Host: "127.0.0.1", Port: &port, User: "u", Password: "pw",
		Attempts: 2, TimeoutMS: 2000, UseSSHConfig: boolPtr(false), HostKeyPolicy: "off",
	})
	if err != nil {
		t.Fatalf("diagnose: %v", err)
	}
	want := map[string]bool{"dns": true, "tcp": true, "banner": true, "auth": true, "shell": true}
	for _, l := range out.Layers {
		if l.Status == probeFail {
			t.Fatalf("layer %s failed: %s", l.Layer, l.Detail)
		}
		delete(want, l.Layer)
	}
	if len(want) > 0 {
		t.Fatalf("missing layers: %v (got %+v)", want, out.Layers)
	}
	if out.Verdict == "" || out.VerdictCode != "" {
		t.Fatalf("healthy ladder should have no code: %+v", out)
	}
	// The banner layer must report the actual identification string.
	for _, l := range out.Layers {
		if l.Layer == "banner" && !strings.Contains(l.Detail, "SSH-2.0") {
			t.Fatalf("banner detail should carry the version: %q", l.Detail)
		}
	}
}

func TestDiagnoseLadderNamesClosedPort(t *testing.T) {
	srv := NewServer(&SessionManager{}, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)
	// Reserve a port, then close it: nothing listens there.
	ts := newTestSSHServer(t, map[string]string{"u": "pw"}, "", "", 0)
	port := ts.port()
	ts.close()
	_, out, err := srv.sshDiagnose(context.Background(), nil, SshDiagnoseParams{
		Host: "127.0.0.1", Port: &port, User: "u", Attempts: 2, TimeoutMS: 300, UseSSHConfig: boolPtr(false), HostKeyPolicy: "off",
	})
	if err != nil {
		t.Fatalf("diagnose: %v", err)
	}
	if out.VerdictCode != CodeDialRefused && out.VerdictCode != CodeDialTimeout {
		t.Fatalf("verdict_code=%q verdict=%q", out.VerdictCode, out.Verdict)
	}
	if len(out.Layers) == 0 || out.Layers[len(out.Layers)-1].Layer != "tcp" {
		t.Fatalf("ladder should stop at tcp: %+v", out.Layers)
	}
	if out.Layers[len(out.Layers)-1].Status != probeFail {
		t.Fatalf("tcp should fail: %+v", out.Layers)
	}
}

// A dead session can be re-established without re-supplying credentials, and
// keeps its identity (id + name) so the caller's bookkeeping stays valid.
func TestReconnectRestoresIdentity(t *testing.T) {
	ts := newTestSSHServer(t, map[string]string{"u": "pw"}, "", "", 0)
	defer ts.close()
	port := ts.port()
	mgr := &SessionManager{}
	srv := NewServer(mgr, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)
	_, opened, err := srv.sshOpen(context.Background(), nil, SshOpenParams{
		Host: "127.0.0.1", Port: &port, User: "u", Password: "pw", Name: "prod",
		UseAgent: boolPtr(false), UseSSHConfig: boolPtr(false),
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	s := mgr.Find(opened.SessionID)
	if s == nil {
		t.Fatal("session not registered")
	}
	// A healthy session must be refused: reconnecting would throw away a
	// working shell.
	if _, _, err := srv.sshReconnect(context.Background(), nil, SessionParams{SessionID: s.ID}); err == nil {
		t.Fatal("reconnect of a healthy session should be refused")
	}
	// Kill it the way a network drop would, then reconnect.
	s.MarkDeath("test: simulated transport loss")
	_, out, err := srv.sshReconnect(context.Background(), nil, SessionParams{SessionID: s.ID})
	if err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	if out.SessionID != s.ID {
		t.Fatalf("identity changed: %q -> %q", s.ID, out.SessionID)
	}
	if out.Name != "prod" {
		t.Fatalf("name lost: %q", out.Name)
	}
	if !strings.Contains(out.Note, "previous shell was lost") {
		t.Fatalf("note should state what was lost: %q", out.Note)
	}
	if mgr.Find(s.ID) == nil {
		t.Fatal("reconnected session is not resolvable by its original id")
	}
}
