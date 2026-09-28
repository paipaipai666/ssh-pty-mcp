// Shared in-process SSH test server: password auth, optional
// keyboard-interactive (MFA), exec, SFTP subsystem (with an injectable slow
// stat), and direct-tcpip "PONG" channels for forward tests.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type testSSHServer struct {
	ln        net.Listener
	cfg       *ssh.ServerConfig
	sftpDelay time.Duration // sleep injected into SFTP Stat
	t         *testing.T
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
	srv := &testSSHServer{ln: ln, cfg: cfg, sftpDelay: sftpDelay, t: t}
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
			go ssh.DiscardRequests(reqs)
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
			h := sftp.InMemHandler()
			if srv.sftpDelay > 0 {
				h.FileList = &slowLister{FileLister: h.FileList, delay: srv.sftpDelay}
			}
			rs := sftp.NewRequestServer(sch, h)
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
					if n > 0 && strings.Contains(string(buf[:n]), "__SPM_PROBE_") {
						sch.Write([]byte("__SPM_PROBE_ok__\r\n"))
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
	delay time.Duration
}

func (l *slowLister) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	if r.Method == "Stat" && l.delay > 0 {
		time.Sleep(l.delay)
	}
	return l.FileLister.Filelist(r)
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
