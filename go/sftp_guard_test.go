// Watchdog tests for SFTP operations (gap 1).
package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestSFTPGuardTimesOutAndResets(t *testing.T) {
	old := sftpTimeout
	sftpTimeout = 200 * time.Millisecond
	defer func() { sftpTimeout = old }()

	srv := newTestSSHServer(t, map[string]string{"u": "pw"}, "", "", 2*time.Second)
	defer srv.close()

	o, err := dialTestServer(t, srv.port(), "u", "pw", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Session.Close()
	mgr := &SessionManager{}
	mgr.Insert(o.Session)

	s := NewServer(mgr, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)
	_, _, err = s.fileStat(context.Background(), nil, FileStatParams{SessionID: o.Session.ID, Path: "/x"})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error, got %v", err)
	}
	// The poisoned client was reset: a healthy call now succeeds.
	srv.sftpDelay.Store(0)
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, _, err := s.fileStat(context.Background(), nil, FileStatParams{SessionID: o.Session.ID, Path: "/"})
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("SFTP did not recover after reset: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestSFTPGuardFastPath(t *testing.T) {
	srv := newTestSSHServer(t, map[string]string{"u": "pw"}, "", "", 0)
	defer srv.close()

	o, err := dialTestServer(t, srv.port(), "u", "pw", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Session.Close()
	mgr := &SessionManager{}
	mgr.Insert(o.Session)

	s := NewServer(mgr, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)
	if _, _, err := s.fileWrite(context.Background(), nil, FileWriteParams{SessionID: o.Session.ID, Path: "/a.txt", Content: "hi", Mode: "overwrite"}); err != nil {
		t.Fatalf("write: %v", err)
	}
	_, out, err := s.fileStat(context.Background(), nil, FileStatParams{SessionID: o.Session.ID, Path: "/a.txt"})
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if out.Size != 2 {
		t.Fatalf("size=%d want 2", out.Size)
	}
	_, list, err := s.fileList(context.Background(), nil, FileListParams{SessionID: o.Session.ID, Path: "/"})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list.Entries) != 1 || list.Entries[0].Name != "a.txt" {
		t.Fatalf("entries=%+v", list.Entries)
	}
	if _, out2, err := s.fileMkdir(context.Background(), nil, FileMkdirParams{SessionID: o.Session.ID, Path: "/d", Parents: true}); err != nil || !out2.Made {
		t.Fatalf("mkdir: %+v %v", out2, err)
	}
	if _, out3, _ := s.fileMkdir(context.Background(), nil, FileMkdirParams{SessionID: o.Session.ID, Path: "/d"}); out3.Made {
		t.Fatal("mkdir on existing dir must report made=false")
	}
}
