// Port forwarding tests (gap 5): local forward over direct-tcpip.
package main

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLocalForwardPumpsBytes(t *testing.T) {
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
	_, opened, err := s.sshForwardOpen(context.Background(), nil, SshForwardOpenParams{
		SessionID:  o.Session.ID,
		Kind:       "local",
		ListenHost: "127.0.0.1",
		ListenPort: ptr(0),
		TargetHost: "ignored",
		TargetPort: ptr(1),
	})
	if err != nil {
		t.Fatalf("open forward: %v", err)
	}
	if opened.ListenPort <= 0 {
		t.Fatalf("no assigned port: %+v", opened)
	}

	// list shows it
	_, listed, err := s.sshForwardList(context.Background(), nil, struct{}{})
	if err != nil || len(listed.Forwards) != 1 || listed.Forwards[0].Kind != "local" {
		t.Fatalf("list: %+v %v", listed, err)
	}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(opened.ListenPort)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "PONG" {
		t.Fatalf("forwarded read: %q %v", buf, err)
	}

	// close
	_, closed, err := s.sshForwardClose(context.Background(), nil, SshForwardCloseParams{ForwardID: opened.ForwardID})
	if err != nil || !closed.Closed {
		t.Fatalf("close: %+v %v", closed, err)
	}
	_, _, err = s.sshForwardClose(context.Background(), nil, SshForwardCloseParams{ForwardID: opened.ForwardID})
	if err == nil || !strings.Contains(err.Error(), "unknown forward") {
		t.Fatalf("double close: %v", err)
	}
}

func TestForwardsCloseWithSession(t *testing.T) {
	srv := newTestSSHServer(t, map[string]string{"u": "pw"}, "", "", 0)
	defer srv.close()

	o, err := dialTestServer(t, srv.port(), "u", "pw", nil)
	if err != nil {
		t.Fatal(err)
	}
	mgr := &SessionManager{}
	mgr.Insert(o.Session)

	s := NewServer(mgr, NewAuditLog(t.TempDir()+"/audit.jsonl"), 16)
	_, opened, err := s.sshForwardOpen(context.Background(), nil, SshForwardOpenParams{
		SessionID: o.Session.ID, Kind: "local",
		ListenHost: "127.0.0.1", ListenPort: ptr(0),
		TargetHost: "x", TargetPort: ptr(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	o.Session.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, listed, _ := s.sshForwardList(context.Background(), nil, struct{}{})
		if len(listed.Forwards) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("forward %s outlived its session", opened.ForwardID)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The listener is actually gone.
	_, err = net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(opened.ListenPort)), 300*time.Millisecond)
	if err == nil {
		t.Fatal("listener still accepting after session close")
	}
}
