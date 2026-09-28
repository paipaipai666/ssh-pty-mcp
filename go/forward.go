// Port forwarding over an open SSH session: local (-L), remote (-R), and
// dynamic (SOCKS5 -D). Each forward owns a listener and a pump goroutine
// per accepted connection; closing a session closes its forwards.
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
)

// forwardEntry is one active port forward.
type forwardEntry struct {
	id        string
	sessionID string
	kind      string // "local" | "remote" | "dynamic"
	listen    net.Listener
	target    string // host:port (empty for dynamic)
	done      chan struct{}
	closeOnce sync.Once
}

func (f *forwardEntry) close() {
	f.closeOnce.Do(func() {
		_ = f.listen.Close()
		close(f.done)
	})
}

// ForwardSummary is the list-tool view of a forward.
type ForwardSummary struct {
	ForwardID  string `json:"forward_id"`
	SessionID  string `json:"session_id"`
	Kind       string `json:"kind"`
	ListenHost string `json:"listen_host"`
	ListenPort int    `json:"listen_port"`
	Target     string `json:"target,omitempty"`
}

func (srv *Server) nextForwardID() string {
	return fmt.Sprintf("f%d", srv.nextForward.Add(1))
}

func (srv *Server) addForward(f *forwardEntry) {
	srv.forwardsMu.Lock()
	defer srv.forwardsMu.Unlock()
	srv.forwards[f.id] = f
}

func (srv *Server) getForward(id string) *forwardEntry {
	srv.forwardsMu.Lock()
	defer srv.forwardsMu.Unlock()
	return srv.forwards[id]
}

func (srv *Server) removeForward(id string) *forwardEntry {
	srv.forwardsMu.Lock()
	defer srv.forwardsMu.Unlock()
	f := srv.forwards[id]
	delete(srv.forwards, id)
	return f
}

// openForward starts a forward of the given kind and registers its cleanup
// on session close.
func (srv *Server) openForward(s *Session, kind, listenHost string, listenPort int, target string) (*forwardEntry, error) {
	id := srv.nextForwardID()
	addr := net.JoinHostPort(listenHost, strconv.Itoa(listenPort))
	var ln net.Listener
	var err error
	if kind == "remote" {
		// The server listens; accepted connections are channelled back here.
		ln, err = s.Client.Listen("tcp", addr)
	} else {
		// local (-L) and dynamic (-D) listen on this machine.
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	f := &forwardEntry{
		id:        id,
		sessionID: s.ID,
		kind:      kind,
		listen:    ln,
		target:    target,
		done:      make(chan struct{}),
	}
	srv.addForward(f)
	s.AddOnClose(func() { srv.closeForwardByID(id) })
	go srv.acceptLoop(s, f)
	return f, nil
}

func (srv *Server) acceptLoop(s *Session, f *forwardEntry) {
	for {
		conn, err := f.listen.Accept()
		if err != nil {
			return // listener closed
		}
		go srv.pumpForward(s, f, conn)
	}
}

func (srv *Server) pumpForward(s *Session, f *forwardEntry, conn net.Conn) {
	defer conn.Close()
	var upstream net.Conn
	var err error
	switch f.kind {
	case "local":
		// Dial the target from the SSH server side.
		upstream, err = s.Client.Dial("tcp", f.target)
	case "remote":
		// Dial the target from this machine.
		upstream, err = net.Dial("tcp", f.target)
	case "dynamic":
		var target string
		target, err = readSocks5Connect(conn)
		if err == nil {
			upstream, err = s.Client.Dial("tcp", target)
		}
	}
	if err != nil {
		return
	}
	defer upstream.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
	select {
	case <-done:
	case <-f.done:
	}
}

func (srv *Server) closeForwardByID(id string) bool {
	f := srv.removeForward(id)
	if f == nil {
		return false
	}
	f.close()
	return true
}

func (srv *Server) closeForwardsOf(sessionID string) {
	srv.forwardsMu.Lock()
	var ids []string
	for id, f := range srv.forwards {
		if f.sessionID == sessionID {
			ids = append(ids, id)
		}
	}
	srv.forwardsMu.Unlock()
	for _, id := range ids {
		srv.closeForwardByID(id)
	}
}

// readSocks5Connect performs the server side of a SOCKS5 handshake
// (no-auth, CONNECT only) and returns the requested target host:port.
func readSocks5Connect(conn net.Conn) (string, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", err
	}
	if head[0] != 0x05 {
		return "", fmt.Errorf("not a socks5 greeting")
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", err
	}
	// Offer no authentication.
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return "", err
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return "", err
	}
	if req[0] != 0x05 || req[1] != 0x01 {
		return "", fmt.Errorf("only socks5 CONNECT is supported")
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 0x03: // domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return "", err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", err
		}
		host = string(b)
	case 0x04: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	default:
		return "", fmt.Errorf("unknown address type %d", req[3])
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(conn, pb); err != nil {
		return "", err
	}
	// Reply success (bound address 0.0.0.0:0).
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb)))), nil
}
