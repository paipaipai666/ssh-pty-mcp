// Transfer integrity: bulk SFTP operations are bounded by progress (not by a
// wall-clock guess), published through an atomic rename, and verified against
// the source before they report success. A transfer that cannot prove its own
// post-condition must fail loudly — silently truncated files are the one
// failure mode an agent cannot detect from a success message.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
)

// Bulk transfers are bounded by progress rather than by a fixed wall clock:
// a slow link is healthy, a silent one is not. A fixed 30s deadline (the old
// sftpTimeout) kills a legitimate 7.5 MB upload on a slow link mid-file.
var (
	transferIdle  = 20 * time.Second   // no bytes move for this long => stalled
	transferFloor = 60 * time.Second   // slack added to the throughput estimate
	transferCap   = 7 * 24 * time.Hour // backstop against a pathological trickle
)

// transferTotal estimates a wall-clock ceiling for size bytes, assuming a
// pessimistic 1 KiB/s floor. The idle watchdog, not this number, is what
// detects a real hang; this only bounds a transfer that keeps trickling just
// fast enough to look alive. It must scale with the file: an earlier 1h cap
// flattened at ~55 MiB and killed healthy large uploads on slow links.
func transferTotal(size int64) time.Duration {
	const floorBytesPerSec = 1024
	if size < 0 {
		size = 0
	}
	total := transferFloor + time.Duration(size/floorBytesPerSec)*time.Second
	if total > transferCap {
		return transferCap
	}
	return total
}

// sftpProgress counts bytes moved, which is what the watchdog watches.
type sftpProgress struct{ n atomic.Int64 }

func (p *sftpProgress) add(d int64)  { p.n.Add(d) }
func (p *sftpProgress) total() int64 { return p.n.Load() }

// progressWriter counts the bytes a download actually wrote to the local file.
type progressWriter struct {
	w io.Writer
	p *sftpProgress
}

func (pw *progressWriter) Write(b []byte) (int, error) {
	n, err := pw.w.Write(b)
	if n > 0 {
		pw.p.add(int64(n))
	}
	return n, err
}

// sftpResetClient drops a poisoned client so the next call starts fresh. The
// stuck goroutine inside pkg/sftp cannot be cancelled; closing the client in
// the background makes its pending ops fail so it unwinds on its own.
func sftpResetClient(s *Session, sc *sftp.Client) {
	s.sftpMu.Lock()
	if s.sftp == sc {
		s.sftp = nil
	}
	s.sftpMu.Unlock()
	go func() { _ = sc.Close() }()
}

// sftpGuardedTransfer runs a bulk op with a progress watchdog. It aborts only
// when no bytes move for transferIdle, or when the size-derived ceiling is
// exceeded — never merely because the transfer is big.
func sftpGuardedTransfer(s *Session, size int64, what string, op func(*sftp.Client, *sftpProgress) (TransferOut, error)) (TransferOut, error) {
	sc, err := s.SFTP()
	if err != nil {
		return TransferOut{}, err
	}
	s.BeginTransfer()
	defer s.EndTransfer()
	prog := &sftpProgress{}
	type res struct {
		v   TransferOut
		err error
	}
	ch := make(chan res, 1)
	go func() {
		v, err := op(sc, prog)
		ch <- res{v, err}
	}()

	idle, total := transferIdle, transferTotal(size)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	deadline := time.Now().Add(total)
	lastBytes := int64(0)
	lastMove := time.Now()
	for {
		select {
		case r := <-ch:
			return r.v, r.err
		case <-tick.C:
			now := prog.total()
			if now != lastBytes {
				lastBytes, lastMove = now, time.Now()
				continue
			}
			if since := time.Since(lastMove); since >= idle {
				sftpResetClient(s, sc)
				moved := ""
				if size > 0 {
					moved = fmt.Sprintf(" (%d of %d bytes moved)", now, size)
				}
				return TransferOut{}, internalMsg(tagf(CodeStalled,
					"%s stalled: no data for %s%s; the SFTP channel was reset. The destination file was NOT touched — retry, and if it stalls again the link (not the tool) is the problem (session %s)",
					what, since.Round(time.Second), moved, s.ID))
			}
			if time.Now().After(deadline) {
				sftpResetClient(s, sc)
				return TransferOut{}, internalMsg(tagf(CodeStalled,
					"%s exceeded its %s ceiling at %d bytes; the SFTP channel was reset and the destination file was NOT touched (session %s)",
					what, total.Round(time.Second), prog.total(), s.ID))
			}
		}
	}
}

// sftpGuardedSize is sftpGuarded with a size-derived ceiling instead of the
// fixed 30s one. Used by two-session copies, where a global byte counter
// cannot tell which side stalled (resetting the wrong client would leave a
// goroutine holding the destination lock forever).
func sftpGuardedSize[Out any](s *Session, size int64, what string, op func(*sftp.Client) (Out, error)) (Out, error) {
	var zero Out
	sc, err := s.SFTP()
	if err != nil {
		return zero, err
	}
	s.BeginTransfer()
	defer s.EndTransfer()
	type res struct {
		v   Out
		err error
	}
	ch := make(chan res, 1)
	go func() {
		v, err := op(sc)
		ch <- res{v, err}
	}()
	total := transferTotal(size)
	timer := time.NewTimer(total)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-timer.C:
		sftpResetClient(s, sc)
		return zero, internalMsg(tagf(CodeStalled,
			"%s exceeded its %s ceiling; the SFTP channel was reset and no partial file was published (session %s)",
			what, total.Round(time.Second), s.ID))
	}
}

// tempSibling returns a hidden temporary path in the same directory as real,
// so the final rename stays within one filesystem and is therefore atomic on
// POSIX servers (and on Windows OpenSSH, which implements posix-rename too).
func tempSibling(real string) string {
	dir, base := path.Split(real)
	if dir == "" {
		dir = "./"
	}
	if base == "" || base == "/" {
		base = strings.TrimSuffix(path.Base(real), "/")
	}
	return dir + "." + base + ".spm-part-" + randToken()
}

// stagingSibling is the DETERMINISTIC staging path an upload resumes from.
// Unlike tempSibling (random, for one-shot atomic replaces) this name must be
// stable across calls: a dropped transfer leaves its bytes here and the next
// ssh_upload to the same destination finds them again instead of starting over.
func stagingSibling(real string) string {
	dir, base := path.Split(real)
	if dir == "" {
		dir = "./"
	}
	if base == "" || base == "/" {
		base = strings.TrimSuffix(path.Base(real), "/")
	}
	return dir + "." + base + ".spm-part"
}

// stagedBytes reports how many bytes a previous attempt left at staged, or 0
// when there is nothing to resume from.
func stagedBytes(sc *sftp.Client, staged string) int64 {
	fi, err := sc.Stat(staged)
	if err != nil || fi.IsDir() {
		return 0
	}
	return fi.Size()
}

// ── staged upload ───────────────────────────────────────────────────────────

// uploadWorkers is how many write requests a staged upload keeps in flight.
// A full pipeline is the difference between one round trip per 32 KiB and
// tens of MB/s on a high-latency link; a server or link that fails under it
// gets retried with fewer workers.
var uploadWorkers = 64

// uploadPacket is the payload of one write request: the 32 KiB every SFTP v3
// server must accept. Larger sizes need MaxPacketUnchecked and a known-good
// server, so the safe size is the default.
const uploadPacket = 32 << 10

// transferAttempts is how many times one ssh_upload call may try: the first
// attempt plus retries that resume from the acknowledged prefix.
var transferAttempts = 3

// transferRetryDelay is the first pause between attempts; each retry doubles
// it. A link that just dropped needs a moment, and a hammered server needs
// more than a moment.
var transferRetryDelay = 500 * time.Millisecond

// retryBackoff is the pause before retry number attempt (2, 3, ...).
func retryBackoff(attempt int) time.Duration {
	if attempt < 2 {
		return 0
	}
	return transferRetryDelay << (attempt - 2)
}

// retryWorkers narrows the pipeline on each retry: a server or link that drops
// under a full window often survives a smaller one.
func retryWorkers(attempt int) int {
	w := uploadWorkers
	for i := 1; i < attempt; i++ {
		w /= 4
	}
	if w < 1 {
		w = 1
	}
	return w
}

// writeStaged streams local[offset:size] into remote and returns the
// contiguous prefix the server ACKNOWLEDGED. Only that prefix may be resumed
// from: pipelined writes that fail can leave gaps, so neither the stored
// length nor pkg/sftp's internal offset is proof of contiguous data.
//
// It replaces File.ReadFrom deliberately. ReadFrom hides which requests were
// acknowledged (and its error offset has changed across releases), which is
// exactly the information a resume needs.
func writeStaged(remote *sftp.File, local *os.File, size, offset int64, workers int, prog *sftpProgress) (int64, error) {
	remaining := size - offset
	if remaining <= 0 {
		return 0, nil
	}
	units := int((remaining + uploadPacket - 1) / uploadPacket)
	if workers < 1 {
		workers = 1
	}
	if workers > units {
		workers = units
	}
	var (
		mu       sync.Mutex
		done     = make([]bool, units)
		acked    int
		firstErr error
	)
	failed := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return firstErr != nil
	}
	jobs := make(chan int, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, uploadPacket)
			for idx := range jobs {
				if failed() {
					continue // drain the queue after the first failure
				}
				off := offset + int64(idx)*uploadPacket
				n := int64(uploadPacket)
				if rem := size - off; rem < n {
					n = rem
				}
				if _, err := local.ReadAt(buf[:n], off); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					continue
				}
				if _, err := remote.WriteAt(buf[:n], off); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					continue
				}
				prog.add(n)
				mu.Lock()
				done[idx] = true
				for acked < units && done[acked] {
					acked++
				}
				mu.Unlock()
			}
		}()
	}
	for i := 0; i < units; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	contiguous := int64(acked) * uploadPacket
	if contiguous > remaining {
		contiguous = remaining
	}
	return contiguous, firstErr
}

// ── resumable staging ───────────────────────────────────────────────────────

// transferMeta identifies the SOURCE a staged copy belongs to. Size alone is
// not enough: a same-length file from another upload would otherwise be
// spliced into the published copy, which is exactly the silent corruption
// this module exists to prevent.
type transferMeta struct {
	Size  int64  `json:"size"`
	Mtime int64  `json:"mtime"` // UnixNano: two writes of one length differ
	Head  string `json:"head"`  // sha256 of the first metaHeadBytes
}

const metaHeadBytes = 32 << 10

// sourceMeta fingerprints the local file cheaply enough to run per attempt.
func sourceMeta(f *os.File, size int64) (transferMeta, error) {
	fi, err := f.Stat()
	if err != nil {
		return transferMeta{}, err
	}
	n := int64(metaHeadBytes)
	if size < n {
		n = size
	}
	h := sha256.New()
	if n > 0 {
		if _, err := io.Copy(h, io.NewSectionReader(f, 0, n)); err != nil {
			return transferMeta{}, err
		}
	}
	return transferMeta{Size: size, Mtime: fi.ModTime().UnixNano(), Head: hex.EncodeToString(h.Sum(nil))}, nil
}

func stagingMetaPath(staged string) string { return staged + ".json" }

func readTransferMeta(sc *sftp.Client, staged string) (transferMeta, bool) {
	f, err := sc.Open(stagingMetaPath(staged))
	if err != nil {
		return transferMeta{}, false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return transferMeta{}, false
	}
	var m transferMeta
	if json.Unmarshal(raw, &m) != nil {
		return transferMeta{}, false
	}
	return m, true
}

// writeTransferMeta stamps the staging file with its source. It writes in
// place rather than via a rename: a half-written marker parses as "no marker",
// which costs one restart and can never merge bytes from two files.
func writeTransferMeta(sc *sftp.Client, staged string, m transferMeta) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	f, err := sc.Create(stagingMetaPath(staged))
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		_ = sc.Remove(stagingMetaPath(staged))
		return err
	}
	return f.Close()
}

// resumeOffset decides whether the staging file may be continued. It must
// exist, be no longer than the source, and carry the marker of THIS source;
// anything else is discarded before a byte is written, because a staging file
// of unknown provenance can never be merged safely.
func resumeOffset(sc *sftp.Client, staged string, want transferMeta) int64 {
	have, ok := readTransferMeta(sc, staged)
	stagedLen := stagedBytes(sc, staged)
	if ok && have == want && stagedLen > 0 && stagedLen <= want.Size {
		return stagedLen
	}
	if stagedLen > 0 {
		_ = sc.Remove(staged)
	}
	if ok {
		_ = sc.Remove(stagingMetaPath(staged))
	}
	return 0
}

// publishTemp renames tmp onto real. Returns whether the publish was atomic:
// posix-rename replaces in one step, the SFTP v3 fallback moves the old file
// aside first and leaves a small window where the target does not exist.
func publishTemp(sc *sftp.Client, tmp, real string) (atomicPublish bool, err error) {
	if err := sc.PosixRename(tmp, real); err == nil {
		return true, nil
	}
	// Fallback: v3 rename refuses to overwrite an existing target.
	backup := tmp + ".prev"
	hadOld := false
	if _, statErr := sc.Stat(real); statErr == nil {
		if err := sc.Rename(real, backup); err != nil {
			return false, fmt.Errorf("cannot move the existing destination aside: %w", err)
		}
		hadOld = true
	}
	if err := sc.Rename(tmp, real); err != nil {
		if hadOld {
			_ = sc.Rename(backup, real) // best-effort restore
		}
		return false, err
	}
	if hadOld {
		_ = sc.Remove(backup)
	}
	return false, nil
}

// ── verification ────────────────────────────────────────────────────────────

const (
	verifySize   = "size"
	verifySHA256 = "sha256"
	verifyNone   = "none"
)

// parseVerify normalizes the verify parameter. Size is the default: one stat
// round trip catches every truncation, which is the failure that matters.
func parseVerify(v string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", verifySize:
		return verifySize, nil
	case verifySHA256, "sha-256", "hash":
		return verifySHA256, nil
	case verifyNone, "off":
		return verifyNone, nil
	default:
		return "", invalid(fmt.Sprintf("verify must be size|sha256|none, got '%s'", v))
	}
}

// sha256Local hashes a local file.
func sha256Local(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

var sha256HexRe = regexp.MustCompile(`(?i)\b[0-9a-f]{64}\b`)

// shellQuote single-quotes a path for a POSIX shell.
func shellQuote(p string) string {
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

// remoteSHA256 hashes a remote file without assuming a toolchain: coreutils /
// BSD shasum / openssl on POSIX, certutil on Windows targets. The first
// 64-hex token in the output is the digest, which covers all of them.
func remoteSHA256(s *Session, remote string) (sum string, tool string, err error) {
	var cmd string
	if s.Shell == ShellPosix {
		q := shellQuote(remote)
		cmd = fmt.Sprintf("sha256sum %s 2>/dev/null || shasum -a 256 %s 2>/dev/null || openssl dgst -sha256 -r %s 2>/dev/null", q, q, q)
	} else {
		cmd = fmt.Sprintf(`certutil -hashfile "%s" SHA256 2>nul || sha256sum "%s"`, remote, remote)
	}
	out, _, runErr := execCollect(s, cmd, 60*time.Second)
	if m := sha256HexRe.FindString(string(out)); m != "" {
		return strings.ToLower(m), "command", nil
	}
	if runErr != nil {
		return "", "", runErr
	}
	return "", "", fmt.Errorf("no sha256 tool on the remote host")
}

// sha256Readback hashes the file as stored on the server by reading it back.
// Portable but costs a second full transfer, so it is capped and only used
// when no remote hashing tool exists.
func sha256Readback(sc *sftp.Client, remote string, cap int64) (string, error) {
	fi, err := sc.Stat(remote)
	if err != nil {
		return "", err
	}
	if fi.Size() > cap {
		return "", fmt.Errorf("readback would re-transfer %d bytes (cap %d); install sha256sum/certutil or use verify=size", fi.Size(), cap)
	}
	f, err := sc.Open(remote)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// verifyStaged proves the STAGED file (a temp path) matches the source before
// it is published. Verifying after the rename would be too late: a bad publish
// has already replaced the working file. Nothing unverified is ever renamed
// over a destination.
func verifyStaged(s *Session, sc *sftp.Client, staged string, expected int64, want string, wantSum string) (mode string, note string, err error) {
	fi, statErr := sc.Stat(staged)
	if statErr != nil {
		return verifyNone, "", fmt.Errorf("cannot stat the staged file %s: %w", staged, statErr)
	}
	if fi.Size() != expected {
		return verifySize, "", fmt.Errorf("the transfer staged %d of %d bytes — the server accepted the stream but did not store all of it", fi.Size(), expected)
	}
	if want != verifySHA256 {
		return verifySize, "", nil
	}
	sum, tool, hashErr := remoteSHA256(s, staged)
	if hashErr != nil {
		sum, hashErr = sha256Readback(sc, staged, 64<<20)
		tool = "readback"
	}
	if hashErr != nil {
		return verifySize, "size verified; sha256 unavailable (" + hashErr.Error() + ")", nil
	}
	if sum != wantSum {
		return verifySHA256, "", fmt.Errorf("checksum mismatch: source %s, staged copy %s (%s)", wantSum, sum, tool)
	}
	return verifySHA256, "", nil
}

// copyVerify closes the loop on a staged copy: an optional source checksum,
// then a size (and optionally digest) check against the staged destination —
// before it is published.
func copyVerify(from, to *Session, scTo *sftp.Client, realFrom, staged string, srcSize int64, mode string) (string, string, error) {
	want, wantSum, note := verifySize, "", ""
	if mode == verifySHA256 {
		if sum, _, herr := remoteSHA256(from, realFrom); herr == nil {
			want, wantSum = verifySHA256, sum
		} else {
			note = "size verified; sha256 unavailable on the source (" + herr.Error() + ")"
		}
	}
	vmode, vnote, err := verifyStaged(to, scTo, staged, srcSize, want, wantSum)
	if err != nil {
		return "", "", err
	}
	if vnote != "" {
		note = vnote
	}
	if want == verifySHA256 && wantSum != "" && vmode == verifySHA256 {
		return verifySHA256, note, nil
	}
	return verifySize, note, nil
}

// ── fingerprint helpers ─────────────────────────────────────────────────────

// fileFingerprint builds the (size, mtime) fingerprint the read-before-write
// guard compares against.
func fileFingerprint(fi os.FileInfo) Fingerprint {
	return Fingerprint{Size: uint64(fi.Size()), Mtime: uint32(fi.ModTime().Unix())}
}

// markWritten records a completed transfer as known content: after a upload
// the file's fingerprint changes, and without this the next upload to the same
// path is rejected by the read-before-write guard — which is exactly the
// "deploy failed, fix it, redeploy" loop that must not require re-reading the
// whole binary. Only transfers call this; file_write/file_edit keep the strict
// read-what-you-overwrite contract.
func markWritten(s *Session, real string, fi os.FileInfo) {
	if fi == nil {
		return
	}
	s.Coverage(real).Reset(fileFingerprint(fi), uint64(fi.Size()))
}

// hostPort formats a resolved target for dialing.
func hostPort(host string, port int) string {
	return net.JoinHostPort(host, fmt.Sprint(port))
}
