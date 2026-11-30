// Shared in-process SSH test server: password auth, optional
// keyboard-interactive (MFA), exec, SFTP subsystem (with an injectable slow
// stat), and direct-tcpip "PONG" channels for forward tests.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// diagMarkerRe matches the shell marker ssh_diagnose asks the remote to print.
var diagMarkerRe = regexp.MustCompile(`__SPM_DIAG_[0-9a-f]+__`)

type testSSHServer struct {
	ln        net.Listener
	cfg       *ssh.ServerConfig
	sftpDelay atomic.Int64 // ns sleep injected into SFTP Stat (dynamic: tests re-arm it)
	// sftpWriteFailAfter aborts each SFTP upload after that many bytes, to
	// reproduce a transport that dies mid-transfer. Read per file handle so a
	// test can arm it after the SFTP subsystem already exists.
	sftpWriteFailAfter atomic.Int64
	// sftpWriteStall blocks each upload write for that long (nanoseconds),
	// reproducing a link that goes silent without erroring.
	sftpWriteStall atomic.Int64
	// sftpBytesStored counts every byte the server actually stored, so a test
	// can prove a resumed transfer re-sent nothing it already had.
	sftpBytesStored atomic.Int64
	// sftpFailHandles limits the fault to the next N upload handles (-1 = all
	// handles), so a test can fail exactly one attempt and let the retry run.
	sftpFailHandles atomic.Int64
	// dropGlobalRequests swallows connection-level requests without replying,
	// which is what a blackholed TCP path looks like from the client side.
	dropGlobalRequests bool
	sftpOnce           sync.Once
	sftpHandler        sftp.Handlers
	t                  *testing.T
}

// newTestSSHServer starts a server. users maps username → password
// (password auth). mfaUser/mfaCode enable keyboard-interactive for one user
// (password auth is denied for that user).
func newTestSSHServer(t *testing.T, users map[string]string, mfaUser, mfaCode string, sftpDelay time.Duration) *testSSHServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if mfaUser != "" && c.User() == mfaUser {
				return nil, fmt.Errorf("password denied; use keyboard-interactive")
			}
			if want, ok := users[c.User()]; ok && want == string(pass) {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
	}
	if mfaUser != "" {
		cfg.KeyboardInteractiveCallback = func(c ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := challenge(c.User(), "", []string{"Verification code: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(answers) == 1 && answers[0] == mfaCode {
				return nil, nil
			}
			return nil, fmt.Errorf("bad code")
		}
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &testSSHServer{ln: ln, cfg: cfg, t: t}
	// -1 means "every handle is subject to sftpWriteFailAfter" (the historical
	// behaviour); a positive number arms only the next N handles, which is how
	// a test lets a single attempt fail and the retry succeed.
	srv.sftpFailHandles.Store(-1)
	srv.sftpDelay.Store(int64(sftpDelay))
	go srv.acceptLoop()
	return srv
}

func (srv *testSSHServer) port() int {
	return srv.ln.Addr().(*net.TCPAddr).Port
}

func (srv *testSSHServer) close() {
	srv.ln.Close()
}

func (srv *testSSHServer) acceptLoop() {
	for {
		conn, err := srv.ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			_, chans, reqs, err := ssh.NewServerConn(c, srv.cfg)
			if err != nil {
				c.Close()
				return
			}
			// A blackholed path never answers: drop requests without replying.
			if srv.dropGlobalRequests {
				go func() {
					for range reqs { //nolint:revive // drain without replying on purpose
					}
				}()
			} else {
				go ssh.DiscardRequests(reqs)
			}
			for ch := range chans {
				switch ch.ChannelType() {
				case "session":
					sch, inReqs, err := ch.Accept()
					if err != nil {
						continue
					}
					go srv.handleSession(sch, inReqs)
				case "direct-tcpip":
					sch, _, err := ch.Accept()
					if err != nil {
						continue
					}
					sch.Write([]byte("PONG"))
					sch.Close()
				default:
					ch.Reject(ssh.UnknownChannelType, "unsupported")
				}
			}
		}(conn)
	}
}

func (srv *testSSHServer) handleSession(sch ssh.Channel, inReqs <-chan *ssh.Request) {
	for req := range inReqs {
		switch req.Type {
		case "exec":
			var payload struct{ Value string }
			ssh.Unmarshal(req.Payload, &payload)
			req.Reply(true, nil)
			srv.runExec(sch, payload.Value)
			return
		case "subsystem":
			var name struct{ Value string }
			ssh.Unmarshal(req.Payload, &name)
			if name.Value != "sftp" {
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, nil)
			// One filesystem for the whole server, shared across subsystem
			// reconnects — like a real sshd. A test that resets the SFTP
			// client must still find the files it created.
			srv.sftpOnce.Do(func() {
				h := sftp.InMemHandler()
				h.FileList = &slowLister{FileLister: h.FileList, srv: srv}
				h.FilePut = &failingPutter{FileWriter: h.FilePut, srv: srv}
				srv.sftpHandler = h
			})
			rs := sftp.NewRequestServer(sch, srv.sftpHandler)
			go rs.Serve() //nolint:errcheck
		case "pty-req":
			req.Reply(true, nil)
		case "shell":
			req.Reply(true, nil)
			// Minimal fake shell: answer the POSIX shell probe so Open's
			// kind detection completes instantly instead of falling through
			// the 26s pwsh/cmd probes.
			go func() {
				buf := make([]byte, 4096)
				for {
					n, err := sch.Read(buf)
					if n > 0 {
						line := string(buf[:n])
						if strings.Contains(line, "__SPM_PROBE_") {
							sch.Write([]byte("__SPM_PROBE_ok__\r\n"))
						}
						// The diagnostic ladder asks the shell to print its own
						// marker; echo it back so the shell layer can pass.
						if m := diagMarkerRe.FindString(line); m != "" {
							sch.Write([]byte(m + "\r\n"))
						}
					}
					if err != nil {
						return
					}
				}
			}()
		default:
			req.Reply(false, nil)
		}
	}
}

func (srv *testSSHServer) runExec(sch ssh.Channel, command string) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", command)
	} else {
		cmd = exec.Command("sh", "-c", command)
	}
	out, err := cmd.CombinedOutput()
	sch.Write(out)
	code := uint32(0)
	if ee, ok := err.(*exec.ExitError); ok {
		code = uint32(ee.ExitCode())
	} else if err != nil {
		code = 255
	}
	sch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
	sch.Close()
}

// slowLister sleeps before Stat listings to simulate a stalled SFTP server.
type slowLister struct {
	sftp.FileLister
	srv *testSSHServer
}

func (l *slowLister) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	if r.Method == "Stat" {
		if d := time.Duration(l.srv.sftpDelay.Load()); d > 0 {
			time.Sleep(d)
		}
	}
	return l.FileLister.Filelist(r)
}

// failingPutter aborts an upload after the server's sftpWriteFailAfter bytes,
// like a connection dropping in the middle of a transfer. The limit is read
// per file handle so a test can arm it at any time; 0 means "never fail".
type failingPutter struct {
	sftp.FileWriter
	srv *testSSHServer
}

func (p *failingPutter) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	w, err := p.FileWriter.Filewrite(r)
	if err != nil {
		return nil, err
	}
	// A positive budget arms only the next N PAYLOAD handles: the fault is
	// spent by the attempt it lands on, so the retry can be exercised. Staging
	// markers are bookkeeping and never consume the budget.
	armed := true
	if !strings.HasSuffix(r.Filepath, ".json") {
		for {
			n := p.srv.sftpFailHandles.Load()
			if n < 0 {
				break
			}
			if n == 0 {
				armed = false
				break
			}
			if p.srv.sftpFailHandles.CompareAndSwap(n, n-1) {
				break
			}
		}
	}
	return &failingWriterAt{WriterAt: w, srv: p.srv, path: r.Filepath, armed: armed}, nil
}

type failingWriterAt struct {
	io.WriterAt
	srv       *testSSHServer
	path      string
	armed     bool
	mu        sync.Mutex // writes are pipelined: counters must not race
	failAfter int64
	written   int64
}

// count records stored payload bytes. Staging markers are bookkeeping, not
// payload, so tests can measure exactly how much of a file was re-sent.
func (f *failingWriterAt) count(n int) {
	if strings.HasSuffix(f.path, ".json") {
		return
	}
	f.srv.sftpBytesStored.Add(int64(n))
}

func (f *failingWriterAt) WriteAt(b []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if stall := f.srv.sftpWriteStall.Load(); stall > 0 {
		time.Sleep(time.Duration(stall))
	}
	f.failAfter = f.srv.sftpWriteFailAfter.Load()
	if !f.armed || f.failAfter <= 0 {
		n, err := f.WriterAt.WriteAt(b, off)
		f.count(n)
		return n, err
	}
	remaining := f.failAfter - f.written
	if remaining <= 0 {
		return 0, fmt.Errorf("injected transport failure after %d bytes", f.written)
	}
	if int64(len(b)) > remaining {
		b = b[:remaining]
	}
	n, err := f.WriterAt.WriteAt(b, off)
	f.written += int64(n)
	f.count(n)
	if err == nil && f.written >= f.failAfter {
		err = fmt.Errorf("injected transport failure after %d bytes", f.written)
	}
	return n, err
}

// dialTestServer opens a client connection through the real tool stack.
func dialTestServer(t *testing.T, port int, user, password string, gate *AuthGate) (*Opened, error) {
	t.Helper()
	return Open(&ConnectParams{
		Host: "127.0.0.1", Port: port, User: user, Password: password,
		UseAgent: false, UseSSHConfig: false, HostKeyPolicy: HostKeyOff,
		Mode: modeUnrestricted, Cols: 120, Rows: 32,
		ConnectTimeout: 5 * time.Second, Gate: gate,
	}, &SessionManager{})
}
