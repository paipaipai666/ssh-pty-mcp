// MCP tool layer: 22 tools over the session core. Tool descriptions carry
// routing guidance — agent fluency depends on them.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/text/encoding/simplifiedchinese"
)

// Server is the MCP server state.
type Server struct {
	sessions    *SessionManager
	audit       *AuditLog
	maxSessions int

	tasksMu  sync.Mutex
	tasks    map[string]*taskEntry
	nextTask atomic.Uint64

	forwardsMu  sync.Mutex
	forwards    map[string]*forwardEntry
	nextForward atomic.Uint64

	authMu      sync.Mutex
	pendingAuth map[string]*authPending
	nextAuth    atomic.Uint64
}

// authPending is an interactive-auth handshake waiting for answers.
type authPending struct {
	gate    *AuthGate
	done    <-chan authResult
	created time.Time
}

type taskEntry struct {
	mu        sync.Mutex
	sessionID string
	started   time.Time
	done      bool
	doneAt    time.Time
	result    *SshShellOut
	err       string
	cancelled bool
	// cancel asks the runner to interrupt the remote command. It is closed
	// exactly once (cancelOnce) so cancel and a second cancel cannot panic;
	// the runner owns the interrupt itself, because only it knows the token
	// whose scaffold has to be re-queued after the tty flush.
	cancel     chan struct{}
	cancelOnce sync.Once
}

// signalCancel asks the runner to stop the remote command. Safe to repeat.
func (e *taskEntry) signalCancel() { e.cancelOnce.Do(func() { close(e.cancel) }) }

// complete stores a task's outcome (no-op once cancelled).
func (e *taskEntry) complete(out *SshShellOut) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cancelled {
		return
	}
	e.done = true
	e.doneAt = time.Now()
	e.result = out
}

// fail stores a task's error (no-op once cancelled).
func (e *taskEntry) fail(msg string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cancelled {
		return
	}
	e.done = true
	e.doneAt = time.Now()
	e.err = msg
}

// NewServer wires the tool layer.
func NewServer(sessions *SessionManager, audit *AuditLog, maxSessions int) *Server {
	return &Server{
		sessions:    sessions,
		audit:       audit,
		maxSessions: maxSessions,
		tasks:       map[string]*taskEntry{},
		forwards:    map[string]*forwardEntry{},
		pendingAuth: map[string]*authPending{},
	}
}

func invalid(msg string) error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: msg}
}

func internalErr(err error) error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: err.Error()}
}

func internalMsg(msg string) error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: msg}
}

func (srv *Server) liveSession(idOrName string) (*Session, error) {
	s := srv.sessions.Find(idOrName)
	if s == nil {
		return nil, invalid(fmt.Sprintf("unknown session '%s'; call ssh_open first", idOrName))
	}
	if err := s.CheckAlive(); err != nil {
		return nil, invalid(err.Error())
	}
	return s, nil
}

// ── Param / output types ────────────────────────────────────────────────────

type SshOpenParams struct {
	Server          string   `json:"server,omitempty" jsonschema:"Named server from ~/.ssh-pty-mcp/servers.toml. Explicit params below override registry values."`
	Host            string   `json:"host,omitempty" jsonschema:"Hostname, IP, or a Host alias from ~/.ssh/config. Optional when server provides one."`
	Port            *int     `json:"port,omitempty" jsonschema:"SSH port. Omit to use ~/.ssh/config or 22."`
	User            string   `json:"user,omitempty" jsonschema:"Login user. Omit to use ~/.ssh/config."`
	Name            string   `json:"name,omitempty" jsonschema:"Optional alias for this session (must be unique). Usable anywhere session_id is accepted."`
	ProxyJump       string   `json:"proxy_jump,omitempty" jsonschema:"ProxyJump spec: the name/id of an existing open session (reused as the jump host, no second connection), an alias from servers.toml / ~/.ssh/config, or user@host[:port]."`
	Mode            string   `json:"mode,omitempty" jsonschema:"Command policy: unrestricted (default), readonly (mutating tools blocked + built-in dangerous command list refused), restricted (every command segment — split at ; && || newlines — must match an allow regex; command substitution with backticks or $( ) is refused). Restricted is a guard, not a sandbox."`
	Allow           []string `json:"allow,omitempty" jsonschema:"Allowlist regexes for mode=restricted."`
	Password        string   `json:"password,omitempty" jsonschema:"Password auth (tried after key/agent). Never logged."`
	PrivateKey      string   `json:"private_key,omitempty" jsonschema:"Path to a private key file (~ allowed)."`
	Passphrase      string   `json:"passphrase,omitempty" jsonschema:"Passphrase for the private key. Never logged."`
	UseAgent        *bool    `json:"use_agent,omitempty" jsonschema:"Try the local SSH agent (SSH_AUTH_SOCK; Windows named pipe). Default true."`
	UseSSHConfig    *bool    `json:"use_ssh_config,omitempty" jsonschema:"Resolve host/port/user/identity via ~/.ssh/config. Default true."`
	HostKeyPolicy   string   `json:"host_key_policy,omitempty" jsonschema:"accept-new (default, uses ~/.ssh/known_hosts) or off."`
	Cols            int      `json:"cols,omitempty" jsonschema:"PTY columns. Default 120."`
	Rows            int      `json:"rows,omitempty" jsonschema:"PTY rows. Default 32."`
	ConnectTimeout  int64    `json:"connect_timeout_ms,omitempty" jsonschema:"Connect timeout in milliseconds. Default 15000."`
	InteractiveAuth *bool    `json:"interactive_auth,omitempty" jsonschema:"Surface keyboard-interactive (MFA) prompts instead of answering them with the password. When prompts arrive and mfa_answers cannot satisfy them, ssh_open returns auth_id + prompts; complete with ssh_auth_answer. Default false (legacy: password answers every prompt)."`
	MfaAnswers      []string `json:"mfa_answers,omitempty" jsonschema:"Preloaded answers for interactive auth (e.g. a TOTP code), consumed in order across prompt rounds. Only used when interactive_auth=true."`
	Force           bool     `json:"force,omitempty" jsonschema:"Open a second connection even when a live session to the same user@host:port already exists. Without it, ssh_open refuses and names the existing session — one target, one session, unless you say otherwise."`
	NoDiagnose      *bool    `json:"no_diagnose,omitempty" jsonschema:"Skip the automatic layer probe when the connect fails. Default false: a transport-class failure runs the probe ladder once and appends the verdict."`
}

type SshOpenOut struct {
	SessionID  string `json:"session_id,omitempty"`
	ShellKind  string `json:"shell_kind,omitempty"`
	Target     string `json:"target,omitempty"`
	AuthMethod string `json:"auth_method,omitempty"`
	Name       string `json:"name,omitempty"`
	Mode       string `json:"mode,omitempty"`
	// Attempts is present when a retry was needed: a flaky path shows up as
	// data instead of a mystery.
	Attempts []OpenAttempt `json:"attempts,omitempty"`
	// Present instead of session_id when interactive auth needs answers.
	AuthID  string   `json:"auth_id,omitempty"`
	Prompts []string `json:"prompts,omitempty"`
	// Note explains anything the caller must know about the session's state.
	Note string `json:"note,omitempty"`
}

type SessionParams struct {
	SessionID string `json:"session_id"`
}

type ClosedOut struct {
	Closed bool `json:"closed"`
}

type ListEntry struct {
	SessionID string `json:"session_id"`
	Name      string `json:"name,omitempty"`
	Target    string `json:"target"`
	ShellKind string `json:"shell_kind"`
	Alive     bool   `json:"alive"`
	IdleSecs  int64  `json:"idle_secs"`
}

type ListOut struct {
	Sessions []ListEntry `json:"sessions"`
}

type SshAddServerParams struct {
	Name       string   `json:"name" jsonschema:"Registry name, usable as ssh_open(server=...) and as a proxy_jump hop. Must not be empty or contain whitespace/[ ] \\\" = #."`
	Host       string   `json:"host" jsonschema:"Hostname or IP."`
	Port       *int     `json:"port,omitempty"`
	User       string   `json:"user,omitempty"`
	Password   string   `json:"password,omitempty" jsonschema:"Stored in plaintext — prefer private_key. File gets chmod 600 on Unix when a password is present."`
	PrivateKey string   `json:"private_key,omitempty"`
	Passphrase string   `json:"passphrase,omitempty"`
	ProxyJump  string   `json:"proxy_jump,omitempty"`
	Mode       string   `json:"mode,omitempty" jsonschema:"unrestricted (default), readonly, or restricted."`
	Allow      []string `json:"allow,omitempty" jsonschema:"Allowlist regexes, used when mode=restricted."`
	Overwrite  *bool    `json:"overwrite,omitempty" jsonschema:"Replace an existing entry with the same name instead of erroring. Optional — omit it when adding a new entry; only meaningful when the name already exists."`
}

type AddServerOut struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Overwritten bool   `json:"overwritten"`
}

type ListServersOut struct {
	Servers   []ServerSummary `json:"servers"`
	LoadError string          `json:"load_error,omitempty"`
}

type SshShellParams struct {
	SessionID      string `json:"session_id"`
	Command        string `json:"command" jsonschema:"Shell command. Runs in the persistent shell: cwd/env survive."`
	TimeoutMS      int64  `json:"timeout_ms,omitempty" jsonschema:"Command timeout in milliseconds. Default 30000. On timeout returns partial output with timed_out=true (the command keeps running)."`
	MaxOutputBytes int64  `json:"max_output_bytes,omitempty" jsonschema:"Keep at most this many bytes of output (tail). Default 65536."`
	StripANSI      *bool  `json:"strip_ansi,omitempty" jsonschema:"Strip ANSI escape sequences (colors, readline artifacts) from output. Default true; set false to preserve colors/control sequences."`
}

type SshShellOut struct {
	Output       string `json:"output"`
	ExitCode     *int64 `json:"exit_code,omitempty"`
	TimedOut     bool   `json:"timed_out"`
	Truncated    bool   `json:"truncated"`
	StreamOffset int64  `json:"stream_offset"`
	// TaskID is set when the command outlived timeout_ms and was promoted to
	// a background task instead of being reported as a failure. The command is
	// still running remotely; poll ssh_task_status(task_id).
	TaskID string `json:"task_id,omitempty"`
	// Absolute stream offset where this command's output began; page
	// forward with ssh_read_stream(from_offset=output_start_offset).
	OutputStartOffset int64 `json:"output_start_offset"`
}

type SshTypeParams struct {
	SessionID string `json:"session_id"`
	Text      string `json:"text" jsonschema:"Text written verbatim to the PTY (no implicit newline — include \\n to submit)."`
}

type SeqOut struct {
	Seq          uint64 `json:"seq"`
	StreamOffset int64  `json:"stream_offset"`
}

type SshPressParams struct {
	SessionID string `json:"session_id"`
	Key       string `json:"key" jsonschema:"Key spec, e.g. q, enter, ctrl+c, ctrl+x, shift+tab, up, f5."`
}

type SshSignalParams struct {
	SessionID string `json:"session_id"`
	Signal    string `json:"signal" jsonschema:"sigint | sigquit | sigterm | sigkill | sighup | sigtstp"`
}

type SentOut struct {
	Sent bool `json:"sent"`
}

type SshExpectParams struct {
	SessionID  string `json:"session_id"`
	Pattern    string `json:"pattern" jsonschema:"Regex to wait for."`
	Mode       string `json:"mode,omitempty" jsonschema:"stream (default): match raw output arriving after from_offset. screen: match the rendered terminal screen."`
	FromOffset *int64 `json:"from_offset,omitempty" jsonschema:"Stream offset to start matching from — use the stream_offset returned by ssh_type/ssh_press/ssh_shell to avoid missing output that arrived between the triggering action and this call. Default: current end."`
	TimeoutMS  int64  `json:"timeout_ms,omitempty" jsonschema:"Wait timeout in milliseconds. Default 10000."`
	MaxBytes   int64  `json:"max_bytes,omitempty" jsonschema:"Max bytes of accumulated output returned on timeout/EOF. Default 65536."`
}

type SshExpectOut struct {
	Matched  bool     `json:"matched"`
	Text     string   `json:"text"`
	Captures []string `json:"captures"`
	TimedOut bool     `json:"timed_out"`
}

type SshScreenParams struct {
	SessionID string  `json:"session_id"`
	SinceSeq  *uint64 `json:"since_seq,omitempty" jsonschema:"Logical-clock anchor returned by ssh_type/ssh_press/ssh_shell."`
	Wait      string  `json:"wait,omitempty" jsonschema:"none: immediate. change: wait for any new output. quiet: wait for change then no output for settle_ms. Default none."`
	SettleMS  int64   `json:"settle_ms,omitempty" jsonschema:"Quiet-settle window in milliseconds. Default 250."`
	TimeoutMS int64   `json:"timeout_ms,omitempty" jsonschema:"Wait timeout in milliseconds. Default 10000."`
	TailLines *int    `json:"tail_lines,omitempty" jsonschema:"Return only the last N lines of the screen (e.g. 1 = just the prompt line). Default: full viewport."`
}

type SshScreenOut struct {
	Screen   string `json:"screen"`
	Seq      uint64 `json:"seq"`
	IdleMS   int64  `json:"idle_ms"`
	TimedOut bool   `json:"timed_out"`
}

type FileReadParams struct {
	SessionID string `json:"session_id"`
	Path      string `json:"path"`
	Offset    int64  `json:"offset,omitempty" jsonschema:"Byte offset to start reading from. Default 0."`
	Limit     int64  `json:"limit,omitempty" jsonschema:"Max bytes to read. Default 262144."`
}

type FileReadOut struct {
	Content string `json:"content"`
	Size    int64  `json:"size"`
	EOF     bool   `json:"eof"`
}

type FileWriteParams struct {
	SessionID string `json:"session_id"`
	Path      string `json:"path"`
	Content   string `json:"content" jsonschema:"UTF-8 text only — for binary content, stage it locally and use ssh_upload."`
	Mode      string `json:"mode,omitempty" jsonschema:"overwrite (default; requires a prior full file_read) or append."`
}

type FileWriteOut struct {
	BytesWritten int64 `json:"bytes_written"`
}

type TransferParams struct {
	SessionID  string `json:"session_id"`
	LocalPath  string `json:"local_path"`
	RemotePath string `json:"remote_path"`
	Verify     string `json:"verify,omitempty" jsonschema:"Post-transfer proof. size (default): one stat round trip, catches truncation and short writes. sha256: also compares digests (downgrades to size, with a note, when the remote has no hashing tool). none: report the byte count only."`
}

type SshCopyParams struct {
	FromSession string `json:"from_session"`
	FromPath    string `json:"from_path"`
	ToSession   string `json:"to_session"`
	ToPath      string `json:"to_path"`
	Verify      string `json:"verify,omitempty" jsonschema:"size (default) or sha256 (hashes both sides with a remote tool when available)."`
}

type TransferOut struct {
	Bytes      int64  `json:"bytes"`
	LocalSize  int64  `json:"local_size,omitempty"`
	RemoteSize int64  `json:"remote_size,omitempty"`
	Verified   bool   `json:"verified"`
	Verify     string `json:"verify"`
	// Atomic: the destination was replaced by rename, never truncated in
	// place, so a failed transfer cannot have damaged the previous version.
	Atomic bool `json:"atomic"`
	// ResumedFrom: bytes a previous, interrupted attempt had already staged
	// and this call reused instead of pushing them again.
	ResumedFrom int64 `json:"resumed_from,omitempty"`
	// Attempts: how many transfers this call needed (1 = no retry).
	Attempts int    `json:"attempts,omitempty"`
	Note     string `json:"note,omitempty"`
}

type SshExecParams struct {
	SessionID      string `json:"session_id"`
	Command        string `json:"command" jsonschema:"Command executed via a one-shot SSH exec channel (stateless: no cwd/env carryover, no interaction with the persistent shell). Recommended entry for multi-line scripts (heredocs) and non-UTF-8 targets."`
	TimeoutMS      int64  `json:"timeout_ms,omitempty" jsonschema:"Timeout in milliseconds. Default 30000."`
	MaxOutputBytes int64  `json:"max_output_bytes,omitempty" jsonschema:"Max bytes kept per stream (tail). Default 65536."`
	StripANSI      *bool  `json:"strip_ansi,omitempty" jsonschema:"Strip ANSI escape sequences. Default true."`
	Encoding       string `json:"encoding,omitempty" jsonschema:"Remote output encoding: utf-8 (default) or gbk (Windows cmd.exe code page 936 targets; decoded to UTF-8). ssh_shell is byte-offset based and stays raw — use ssh_exec for GBK hosts."`
}

type SshExecOut struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	ExitCode  *int64 `json:"exit_code,omitempty"`
	TimedOut  bool   `json:"timed_out"`
	Truncated bool   `json:"truncated"`
}

type SshReadyParams struct {
	SessionID      string `json:"session_id"`
	ProbeTimeoutMS int64  `json:"probe_timeout_ms,omitempty" jsonschema:"How long to wait for the shell to answer, in milliseconds. Default 2000."`
}

type SshReadyOut struct {
	Ready bool `json:"ready"`
	// Detail explains a false answer without spending an error.
	Detail string `json:"detail,omitempty"`
}

type SshShellAsyncParams struct {
	SessionID      string `json:"session_id"`
	Command        string `json:"command"`
	TimeoutMS      int64  `json:"timeout_ms,omitempty" jsonschema:"Command timeout in milliseconds. Default 600000."`
	MaxOutputBytes int64  `json:"max_output_bytes,omitempty" jsonschema:"Keep at most this many bytes of output (tail). Default 65536."`
	StripANSI      *bool  `json:"strip_ansi,omitempty"`
}

type SshShellAsyncOut struct {
	TaskID string `json:"task_id"`
}

type SshTaskStatusParams struct {
	TaskID string `json:"task_id"`
	WaitMS int64  `json:"wait_ms,omitempty" jsonschema:"Block up to this long waiting for completion. Default 0 (instant)."`
}

type SshTaskCancelParams struct {
	TaskID string `json:"task_id"`
}

type SshTaskCancelOut struct {
	Cancelled bool `json:"cancelled"`
}

type SshTaskStatusOut struct {
	Status    string `json:"status"`
	Session   string `json:"session_id,omitempty"`
	ElapsedMS int64  `json:"elapsed_ms,omitempty"`
	Output    string `json:"output,omitempty"`
	ExitCode  *int64 `json:"exit_code,omitempty"`
	TimedOut  *bool  `json:"timed_out,omitempty"`
	Error     string `json:"error,omitempty"`
}

type SshTaskListParams struct {
	SessionID string `json:"session_id,omitempty" jsonschema:"Only list tasks belonging to this session."`
}

type TaskSummary struct {
	TaskID    string `json:"task_id"`
	SessionID string `json:"session_id"`
	Status    string `json:"status"` // running | done | error
	ElapsedMS int64  `json:"elapsed_ms"`
	ExitCode  *int64 `json:"exit_code,omitempty"`
}

type SshTaskListOut struct {
	Tasks []TaskSummary `json:"tasks"`
}

type FileEditParams struct {
	SessionID  string `json:"session_id"`
	Path       string `json:"path"`
	OldString  string `json:"old_string" jsonschema:"Exact text to find. Must match at least once; multiple matches are an error unless replace_all is set."`
	NewString  string `json:"new_string"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

type FileEditOut struct {
	Replacements int64  `json:"replacements"`
	Context      string `json:"context"`
}

type FileMkdirParams struct {
	SessionID string `json:"session_id"`
	Path      string `json:"path"`
	Parents   bool   `json:"parents,omitempty" jsonschema:"Create parent directories as needed (like mkdir -p). Default false: fails if the parent does not exist."`
}

type FileMkdirOut struct {
	Made bool `json:"made"`
}

type FileListParams struct {
	SessionID string `json:"session_id"`
	Path      string `json:"path"`
}

type FileListEntry struct {
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	Mtime int64  `json:"mtime"`
	IsDir bool   `json:"is_dir"`
	Mode  string `json:"mode"`
}

type FileListOut struct {
	Entries []FileListEntry `json:"entries"`
}

type FileStatParams struct {
	SessionID string `json:"session_id"`
	Path      string `json:"path"`
}

type FileStatOut struct {
	Size  int64  `json:"size"`
	Mtime int64  `json:"mtime"`
	IsDir bool   `json:"is_dir"`
	Mode  string `json:"mode"`
}

type SshKnownHostsParams struct {
	Action string `json:"action" jsonschema:"list | remove"`
	Host   string `json:"host,omitempty" jsonschema:"Host to remove (required for action=remove)."`
	Port   *int   `json:"port,omitempty" jsonschema:"Port for action=remove; default 22. Listings are keyed [host]:port for non-standard ports."`
}

type SshKnownHostsOut struct {
	Entries []KnownHostsEntry `json:"entries,omitempty"`
	Removed int               `json:"removed,omitempty"`
}

type SshResizeParams struct {
	SessionID string `json:"session_id"`
	Cols      int    `json:"cols" jsonschema:"New PTY width in columns (1-1000)."`
	Rows      int    `json:"rows" jsonschema:"New PTY height in rows (1-1000)."`
}

type SshResizeOut struct {
	Resized bool `json:"resized"`
}

type SshForwardOpenParams struct {
	SessionID  string `json:"session_id"`
	Kind       string `json:"kind" jsonschema:"local (-L: listen here, target reached from the SSH server) | remote (-R: server listens, target reached from this machine) | dynamic (-D: local SOCKS5 proxy, target reached from the SSH server)."`
	ListenHost string `json:"listen_host" jsonschema:"Address to listen on; use 127.0.0.1 to restrict to this machine. For kind=remote the SSH server binds it."`
	ListenPort *int   `json:"listen_port,omitempty" jsonschema:"Port to listen on; 0 or omit for an OS-assigned (local/dynamic) or server-assigned (remote) port. The bound port is returned."`
	TargetHost string `json:"target_host,omitempty" jsonschema:"Required for kind=local and kind=remote: the host to forward connections to."`
	TargetPort *int   `json:"target_port,omitempty" jsonschema:"Required for kind=local and kind=remote."`
}

type SshForwardOpenOut struct {
	ForwardID  string `json:"forward_id"`
	ListenHost string `json:"listen_host"`
	ListenPort int    `json:"listen_port"`
}

type SshForwardCloseParams struct {
	ForwardID string `json:"forward_id"`
}

type SshForwardCloseOut struct {
	Closed bool `json:"closed"`
}

type SshForwardListOut struct {
	Forwards []ForwardSummary `json:"forwards"`
}

type SshAuthAnswerParams struct {
	AuthID  string   `json:"auth_id" jsonschema:"The auth_id returned by ssh_open when interactive auth is pending."`
	Answers []string `json:"answers" jsonschema:"Answers to the surfaced prompts, in order (e.g. the TOTP code)."`
}

type SshReadStreamParams struct {
	SessionID string `json:"session_id"`
	// Byte cursor (byte mode).
	FromOffset *int64 `json:"from_offset,omitempty" jsonschema:"Byte cursor: absolute stream offset to start from. Omit to start at the oldest retained byte. Use output_start_offset / stream_offset from ssh_shell, or next_offset from a previous call."`
	// Line cursor (line mode).
	FromLine  *int64 `json:"from_line,omitempty" jsonschema:"Line cursor (line mode): 0-based line index within the retained window. Line mode never cuts a line in half and strips ANSI per line."`
	MaxBytes  int64  `json:"max_bytes,omitempty" jsonschema:"Max bytes to return. Default 65536."`
	MaxLines  int64  `json:"max_lines,omitempty" jsonschema:"Line mode: return at most this many whole lines. Default 200."`
	StripANSI *bool  `json:"strip_ansi,omitempty" jsonschema:"Line mode only: strip ANSI escape sequences (default true). Byte mode always returns raw bytes, so offsets stay exact."`
}

type SshReadStreamOut struct {
	Content    string `json:"content"`
	NextOffset int64  `json:"next_offset"`
	Mode       string `json:"mode"`
	NextLine   int64  `json:"next_line,omitempty" jsonschema:"Line mode: the line index to pass as from_line next time."`
	Lines      int64  `json:"lines,omitempty"`
	// Partial: the returned last line has no newline yet (end of the
	// currently buffered output). Later output may extend it.
	Partial       bool   `json:"partial,omitempty"`
	EOF           bool   `json:"eof"`
	TruncatedFrom *int64 `json:"truncated_from,omitempty" jsonschema:"Set when bytes before this offset have fallen out of the 1 MiB ring buffer."`
}

// ── Shared helpers ──────────────────────────────────────────────────────────

var ansiRe = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)")

func tailChars(s string, max int) string {
	if len(s) <= max {
		return s
	}
	start := len(s) - max
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func stripANSI(s string) string {
	return ansiRe.ReplaceAllString(s, "")
}

func trimOutput(s string) string {
	return strings.TrimRightFunc(strings.TrimLeft(s, "\r\n"), unicode.IsSpace)
}

func randToken() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		binary.LittleEndian.PutUint32(b[:], uint32(time.Now().UnixNano()))
	}
	return fmt.Sprintf("%08x", binary.LittleEndian.Uint32(b[:]))
}

func defaultTrue(p *bool) bool { return p == nil || *p }

func int64Or(p *int64, d int64) int64 {
	if p == nil || *p == 0 {
		return d
	}
	return *p
}

func intOrZero(v int, d int) int {
	if v == 0 {
		return d
	}
	return v
}

// sftpTimeout bounds every SFTP operation: a stalled SFTP channel would
// otherwise block a tool call forever (shell tools have timeout_ms; file
// tools previously had nothing).
var sftpTimeout = 30 * time.Second

// sftpGuarded runs op against the session's SFTP client with a watchdog.
// On timeout the cached client is closed and reset so the next call starts
// fresh; the stuck goroutine leaks but cannot affect new calls.
func sftpGuarded[Out any](s *Session, op func(*sftp.Client) (Out, error)) (Out, error) {
	type res struct {
		v   Out
		err error
	}
	sc, err := s.SFTP()
	if err != nil {
		var zero Out
		return zero, err
	}
	ch := make(chan res, 1)
	go func() {
		v, err := op(sc)
		ch <- res{v, err}
	}()
	timer := time.NewTimer(sftpTimeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-timer.C:
		s.sftpMu.Lock()
		if s.sftp == sc {
			s.sftp = nil
		}
		s.sftpMu.Unlock()
		// pkg/sftp Client.Close waits for in-flight ops that can never
		// complete; close in the background and let the fresh client take
		// over immediately.
		go func() { _ = sc.Close() }()
		var zero Out
		return zero, fmt.Errorf("sftp operation timed out after %s (session %s); SFTP subsystem was reset, retry", sftpTimeout, s.ID)
	}
}

// checkMutation gates mutating file tools in readonly mode.
func checkMutation(s *Session, tool string) error {
	if s.Mode.Label() == "readonly" {
		return invalid(fmt.Sprintf("blocked by session mode=readonly: %s is a mutating operation", tool))
	}
	return nil
}

// guardCheck enforces the read-before-write rule: overwrite of an existing
// non-empty file requires full read coverage tagged with the current
// (size, mtime) fingerprint.
func guardCheck(s *Session, real string, fp Fingerprint, tool string) error {
	cov := s.Coverage(real)
	missing := cov.Missing(interval{0, fp.Size, fp}, fp)
	if len(missing) == 0 {
		return nil
	}
	ranges := make([]string, len(missing))
	for i, g := range missing {
		ranges[i] = fmt.Sprintf("[%d, %d)", g.start, g.end)
	}
	return invalid(fmt.Sprintf("%s denied: %s not fully read (missing %s) or changed since read; run file_read first",
		tool, real, strings.Join(ranges, ", ")))
}

func realPath(sc *sftp.Client, path string) string {
	if real, err := sc.RealPath(path); err == nil {
		return real
	}
	return path
}

// devInode returns the dev:inode identity of a remote path via a one-shot
// exec channel (SFTP v3 attributes carry no inode).
func devInode(s *Session, path string) string {
	q := strings.ReplaceAll(path, "'", `'\''`)
	cmd := fmt.Sprintf("stat -c '%%d:%%i' -- '%s' 2>/dev/null || stat -f '%%d:%%i' -- '%s'", q, q)
	out, _, err := execCollect(s, cmd, 10*time.Second)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// execCollect runs a command on a one-shot exec channel and returns
// (stdout, stderr, error). No PTY, protocol-level exit when available.
func execCollect(s *Session, cmd string, timeout time.Duration) ([]byte, []byte, error) {
	sess, err := s.Client.NewSession()
	if err != nil {
		return nil, nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		sess.Close()
		return nil, nil, err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		sess.Close()
		return nil, nil, err
	}
	if err := sess.Start(cmd); err != nil {
		sess.Close()
		return nil, nil, err
	}
	var outBuf, errBuf []byte
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		outBuf, _ = io.ReadAll(stdout)
	}()
	go func() {
		defer wg.Done()
		errBuf, _ = io.ReadAll(stderr)
	}()
	waitDone := make(chan error, 1)
	go func() { waitDone <- sess.Wait() }()
	var waitErr error
	select {
	case waitErr = <-waitDone:
	case <-time.After(timeout):
		sess.Close()
		<-waitDone
		waitErr = errors.New("timeout")
	}
	wg.Wait()
	return outBuf, errBuf, waitErr
}

// ── runCore ─────────────────────────────────────────────────────────────────

// shellLockWait bounds how long a caller waits for a busy shell before being
// told it is busy. A promoted task can legitimately hold the shell for minutes;
// an unbounded wait would look like a hang.
const shellLockWait = 3 * time.Second

const (
	// cancelSettle lets the line discipline deliver the interrupt — which is
	// also what flushes the queued scaffold — before the scaffold is re-armed.
	cancelSettle = 120 * time.Millisecond
	// cancelGrace bounds how long a cancelled task may keep the shell locked
	// while the interrupt unwinds. It stays under shellLockWait so the caller
	// that cancelled can run its next command without being told it is busy.
	cancelGrace = 2 * time.Second
)

// lockWithin acquires mu, giving up after d.
func lockWithin(mu *sync.Mutex, d time.Duration) bool {
	if mu.TryLock() {
		return true
	}
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		if mu.TryLock() {
			return true
		}
	}
	return false
}

// extractOutput turns the stream slice that precedes the end marker into the
// reported output: noise trimmed, ANSI stripped, tail kept.
func extractOutput(b []byte, markerOff, cmdStart, maxOutput int64, strip bool) (string, bool) {
	end := markerOff - cmdStart
	if end > int64(len(b)) {
		end = int64(len(b))
	}
	s := string(b[:end])
	for len(s) > 0 && (s[0] == '\r' || s[0] == '\n') {
		s = s[1:]
	}
	s = strings.TrimRightFunc(s, unicode.IsSpace)
	if strip {
		s = stripANSI(s)
	}
	s = trimOutput(s)
	truncated := int64(len(s)) > maxOutput
	return tailChars(s, int(maxOutput)), truncated
}

// shellScaffold is the invisible line queued right after a command: it puts
// $? into rc, restores echo and the prompt, and prints the end marker. It is
// queued BEFORE the command finishes, so a terminal interrupt can destroy it —
// the line discipline flushes unread input when it delivers ^C. That is why a
// cancelled task re-sends exactly this line (see interruptAndRearm).
func shellScaffold(tok string) string {
	return fmt.Sprintf(" rc=$?; stty echo; PS1=$__spm_ps1; printf '\\n__SPM_%s_%%d__\\n' $rc\n", tok)
}

// interruptAndRearm stops the remote foreground command and puts the shell
// back into a state the runner can finish from. Ctrl-C alone is not enough:
// it flushes the queued scaffold, so the runner would wait for an end marker
// that can never arrive and the shell would stay locked until its timeout.
func interruptAndRearm(s *Session, tok string) {
	_ = s.Write([]byte{0x03})
	// Give the line discipline a moment to deliver the interrupt (which is
	// what flushes the queue) before re-queuing the scaffold.
	time.Sleep(cancelSettle)
	_ = s.Write([]byte(shellScaffold(tok)))
}

// runCore is the shared ssh_shell implementation, also driven by
// ssh_shell_async tasks.
//
// adopt=true means: when the command outlives timeout, do not report a
// failure — the command is still running on the remote shell. Keep the shell
// locked, keep tracking its output in a task, and return the task id. Without
// adoption a timed-out command leaves the shell busy and the next ssh_shell
// call lands in the middle of it.
//
// cancel delivers ssh_task_cancel: the remote command is interrupted, the
// scaffold is re-armed, and the wait is shortened so the shell cannot stay
// locked for the whole timeout after a cancel.
func (srv *Server) runCore(s *Session, command string, timeout time.Duration, maxOutput int64, strip, adopt bool, cancel <-chan struct{}) (*SshShellOut, string, error) {
	if blocked, reason := s.Mode.Check(command); blocked {
		return nil, "", invalid(reason)
	}
	if s.Shell != ShellPosix {
		return nil, "", invalid(fmt.Sprintf("ssh_shell requires a POSIX-like shell (this session is %s); use ssh_exec for one-shot commands or ssh_type + ssh_expect for interactive work", s.Shell))
	}
	if !lockWithin(&s.ioMu, shellLockWait) {
		return nil, "", internalMsg(tagf(CodeShellBusy,
			"session %s is busy: another command still holds the shell (a promoted ssh_shell task, an ssh_shell_async task, or an interactive program). Poll ssh_task_list / ssh_task_status, or use ssh_exec for an isolated one-shot command",
			s.ID))
	}
	locked := true
	defer func() {
		if locked {
			s.ioMu.Unlock()
		}
	}()
	// Let any in-flight output/typing settle.
	waitScreen(s.Shared, nil, WaitQuiet, 100*time.Millisecond, time.Second)

	start := s.Shared.EndOffset()
	tok := randToken()
	preMarker := fmt.Sprintf("__SPM_PRE_%s__", tok)
	// Echo-toggle handshake (event-driven, no fixed sleeps). %s indirection:
	// the echoed PRE line contains the format string, only the real printf
	// output contains the marker.
	if err := s.Write([]byte(fmt.Sprintf(" __spm_ps1=$PS1; PS1=; stty -echo; printf '__SPM_PRE_%%s__\\n' %s\n", tok))); err != nil {
		return nil, "", internalErr(err)
	}
	preTimeout := timeout
	if preTimeout > 5*time.Second {
		preTimeout = 5 * time.Second
	}
	if !waitStreamContains(s.Shared, start, []byte(preMarker), preTimeout) {
		return nil, "", internalMsg("shell did not acknowledge echo toggle: it is busy or an interactive program (vi/passwd/ssh) is running — the scaffolding line may have been consumed by it; inspect with ssh_screen before retrying")
	}
	// Let the post-PRE prompt redraw finish so it cannot leak into the
	// captured output region.
	waitScreen(s.Shared, nil, WaitQuiet, 150*time.Millisecond, 2*time.Second)

	cmdStart := s.Shared.EndOffset()
	if s.bracketedPaste {
		if err := s.Write([]byte("\x1b[200~" + command + "\x1b[201~\n")); err != nil {
			return nil, "", internalErr(err)
		}
	} else {
		if err := s.Write([]byte(command + "\n")); err != nil {
			return nil, "", internalErr(err)
		}
	}
	// Scaffold line (leading space, echo off → invisible, unrecorded)
	// captures rc BEFORE `stty echo` clobbers $?.
	if err := s.Write([]byte(shellScaffold(tok))); err != nil {
		return nil, "", internalErr(err)
	}

	deadline := time.Now().Add(timeout)
	cancelled := false
	var markerOff int64
	var rc int64
	found := false
	for {
		b, _, _ := s.Shared.ReadStream(cmdStart)
		if off, code, ok := findMarker(b, cmdStart, tok); ok {
			markerOff, rc, found = off, code, true
			break
		}
		if s.Shared.EOF() {
			break
		}
		if !cancelled && cancel != nil {
			select {
			case <-cancel:
				cancelled = true
				interruptAndRearm(s, tok)
				// Do not hold the shell for the rest of the timeout: give the
				// interrupt a short grace to unwind, then release the lock even
				// if the command ignored it. The next command's PRE handshake
				// re-synchronises a shell that is still busy.
				if grace := time.Now().Add(cancelGrace); grace.Before(deadline) {
					deadline = grace
				}
			default:
			}
		}
		if remaining := time.Until(deadline); remaining > 0 {
			waitNotifyOrCancel(s.Shared, remaining, cancel)
		} else {
			break
		}
	}

	b, endOffset, _ := s.Shared.ReadStream(cmdStart)
	var output string
	var exitCode *int64
	timedOut := false
	truncated := false
	if found {
		output, truncated = extractOutput(b, markerOff, cmdStart, maxOutput, strip)
		exitCode = &rc
	} else {
		output = strings.TrimRightFunc(string(b), unicode.IsSpace)
		if strip {
			output = stripANSI(output)
		}
		output = trimOutput(output)
		truncated = int64(len(output)) > maxOutput
		output = tailChars(output, int(maxOutput))
		timedOut = true
	}

	if timedOut && adopt && !s.Shared.EOF() {
		// The command is still running remotely and its end marker will arrive
		// later. Hand the shell to a tracker instead of pretending the call
		// failed: the caller gets a task id it can poll.
		taskID, entry := srv.addTask(s.ID)
		locked = false
		go srv.trackAdoptedTask(s, entry, tok, cmdStart, maxOutput, strip)
		srv.audit.Log(s.ID, "ssh_shell", map[string]any{
			"command": command, "timed_out": true, "adopted_task": taskID,
		})
		return &SshShellOut{
			Output: output, TimedOut: true, Truncated: truncated,
			StreamOffset: endOffset, OutputStartOffset: cmdStart, TaskID: taskID,
		}, taskID, nil
	}

	srv.audit.Log(s.ID, "ssh_shell", map[string]any{
		"command":   command,
		"exit_code": exitCode,
		"timed_out": timedOut,
	})
	return &SshShellOut{
		Output:            output,
		ExitCode:          exitCode,
		TimedOut:          timedOut,
		Truncated:         truncated,
		StreamOffset:      endOffset,
		OutputStartOffset: cmdStart,
	}, "", nil
}

// adoptedTaskCeiling bounds how long a promoted task keeps the shell locked.
const adoptedTaskCeiling = 30 * time.Minute

// trackAdoptedTask follows a command that outlived its ssh_shell timeout. It
// owns s.ioMu until the end marker arrives, so no other command can be typed
// into the running process.
func (srv *Server) trackAdoptedTask(s *Session, entry *taskEntry, tok string, cmdStart, maxOutput int64, strip bool) {
	defer s.ioMu.Unlock()
	deadline := time.Now().Add(adoptedTaskCeiling)
	cancelled := false
	for {
		b, endOffset, _ := s.Shared.ReadStream(cmdStart)
		if off, rc, ok := findMarker(b, cmdStart, tok); ok {
			output, truncated := extractOutput(b, off, cmdStart, maxOutput, strip)
			code := rc
			entry.complete(&SshShellOut{
				Output: output, ExitCode: &code, Truncated: truncated,
				StreamOffset: endOffset, OutputStartOffset: cmdStart,
			})
			return
		}
		if s.Shared.EOF() {
			entry.fail("session died while the task was running: " + s.DeathReason())
			return
		}
		if !cancelled && entry.cancel != nil {
			select {
			case <-entry.cancel:
				cancelled = true
				interruptAndRearm(s, tok)
				if grace := time.Now().Add(cancelGrace); grace.Before(deadline) {
					deadline = grace
				}
			default:
			}
		}
		if time.Now().After(deadline) {
			entry.fail(fmt.Sprintf("task still running remotely after %s — the tracker stopped following it; the shell stays locked until the command ends", adoptedTaskCeiling))
			return
		}
		waitNotifyOrCancel(s.Shared, 250*time.Millisecond, entry.cancel)
	}
}

// waitNotify sleeps until the shared state broadcasts or the timeout elapses.
func waitNotify(s *Shared, d time.Duration) {
	waitNotifyOrCancel(s, d, nil)
}

// waitNotifyOrCancel is waitNotify that also wakes when cancel fires. A quiet
// command produces no output, so without this a long wait would never notice a
// cancellation and the shell would stay locked for the rest of its timeout.
func waitNotifyOrCancel(s *Shared, d time.Duration, cancel <-chan struct{}) {
	ch := s.NotifyChan()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
	case <-cancel:
	}
}

// ── ssh_open ────────────────────────────────────────────────────────────────

func (srv *Server) sshOpen(ctx context.Context, req *mcp.CallToolRequest, p SshOpenParams) (*mcp.CallToolResult, SshOpenOut, error) {
	srv.sessions.PruneDead()
	if len(srv.sessions.List()) >= srv.maxSessions {
		return nil, SshOpenOut{}, invalid(fmt.Sprintf("session limit reached (%d); close unused sessions with ssh_close first", srv.maxSessions))
	}
	if p.Name != "" {
		if strings.TrimSpace(p.Name) == "" {
			return nil, SshOpenOut{}, invalid("session name must not be empty or whitespace")
		}
		for _, s := range srv.sessions.List() {
			if s.Name == p.Name {
				return nil, SshOpenOut{}, invalid(fmt.Sprintf("session name '%s' is already in use", p.Name))
			}
		}
	}
	var policy HostKeyPolicy
	switch p.HostKeyPolicy {
	case "", "accept-new":
		policy = HostKeyAcceptNew
	case "off":
		policy = HostKeyOff
	default:
		return nil, SshOpenOut{}, invalid(fmt.Sprintf("host_key_policy must be \"accept-new\" or \"off\", got '%s'", p.HostKeyPolicy))
	}
	// Merge order: explicit params > servers.toml > ~/.ssh/config.
	var entry *ServerEntry
	if p.Server != "" {
		file, problem := LoadServersVerbose()
		e, ok := file.Servers[p.Server]
		switch {
		case ok:
			entry = &e
		case problem != nil:
			return nil, SshOpenOut{}, invalid(fmt.Sprintf("server '%s' not found in %s (registry broken: %s); call ssh_list_servers", p.Server, ServersPath(), *problem))
		default:
			detail := ""
			if _, err := os.Stat(ServersPath()); errors.Is(err, os.ErrNotExist) {
				detail = " (file does not exist)"
			}
			return nil, SshOpenOut{}, invalid(fmt.Sprintf("server '%s' not found in %s%s; call ssh_list_servers", p.Server, ServersPath(), detail))
		}
	}
	host := p.Host
	if host == "" && entry != nil {
		host = entry.Host
	}
	if host == "" {
		return nil, SshOpenOut{}, invalid("host is required (not supplied, not in servers.toml entry)")
	}
	modeStr := p.Mode
	if modeStr == "" && entry != nil {
		modeStr = entry.Mode
	}
	allow := p.Allow
	if len(allow) == 0 && entry != nil {
		allow = entry.Allow
	}
	if modeStr == "" {
		modeStr = "unrestricted"
	}
	var mode SessionMode
	switch modeStr {
	case "unrestricted":
		mode = modeUnrestricted
	case "readonly":
		mode = modeReadOnly
	case "restricted":
		if len(allow) == 0 {
			return nil, SshOpenOut{}, invalid("mode=restricted requires `allow` regexes (or `allow` in the servers.toml entry)")
		}
		var err error
		mode, err = ModeRestricted(allow)
		if err != nil {
			return nil, SshOpenOut{}, invalid(err.Error())
		}
	default:
		return nil, SshOpenOut{}, invalid(fmt.Sprintf("mode must be unrestricted|readonly|restricted, got '%s'", modeStr))
	}
	port := 0
	if p.Port != nil {
		port = *p.Port
	} else if entry != nil && entry.Port != nil {
		port = *entry.Port
	}
	pickStr := func(explicit string, e *ServerEntry, get func(*ServerEntry) string) string {
		if explicit != "" {
			return explicit
		}
		if e != nil {
			return get(e)
		}
		return ""
	}
	user := pickStr(p.User, entry, func(e *ServerEntry) string { return e.User })
	proxyJump := pickStr(p.ProxyJump, entry, func(e *ServerEntry) string { return e.ProxyJump })
	password := pickStr(p.Password, entry, func(e *ServerEntry) string { return e.Password })
	privateKey := pickStr(p.PrivateKey, entry, func(e *ServerEntry) string { return e.PrivateKey })
	passphrase := pickStr(p.Passphrase, entry, func(e *ServerEntry) string { return e.Passphrase })
	useAgent := defaultTrue(p.UseAgent)
	if entry != nil && entry.UseAgent != nil {
		useAgent = *entry.UseAgent
	}
	cp := &ConnectParams{
		Host:           host,
		Port:           port,
		User:           user,
		Name:           p.Name,
		ProxyJump:      proxyJump,
		Mode:           mode,
		Password:       password,
		PrivateKey:     privateKey,
		Passphrase:     passphrase,
		UseAgent:       useAgent,
		UseSSHConfig:   defaultTrue(p.UseSSHConfig),
		HostKeyPolicy:  policy,
		Cols:           intOrZero(p.Cols, 120),
		Rows:           intOrZero(p.Rows, 32),
		ConnectTimeout: time.Duration(int64Or(&p.ConnectTimeout, 15000)) * time.Millisecond,
	}
	if p.InteractiveAuth != nil && *p.InteractiveAuth {
		cp.Gate = NewAuthGate(p.MfaAnswers)
	}
	// One target, one session. Opening the same user@host:port twice — via
	// server= vs host=, or through a resolved ~/.ssh/config alias — is almost
	// always a mistake: it splits shell state across two shells and burns a
	// session slot. Say so instead of silently opening a second connection.
	if target, terr := resolvedTarget(cp); terr == nil && !p.Force {
		if existing := srv.liveSessionForTarget(target); existing != nil {
			label := existing.ID
			if existing.Name != "" {
				label = fmt.Sprintf("%s (name %q)", existing.ID, existing.Name)
			}
			return nil, SshOpenOut{}, invalid(fmt.Sprintf(
				"%s is already open as session %s. Reuse that session_id, pass force=true to open a second independent shell to the same host, or close it with ssh_close first",
				target, label))
		}
	}
	opened, err := Open(cp, srv.sessions)
	var pe *AuthPendingError
	if err != nil && errors.As(err, &pe) {
		authID := fmt.Sprintf("a%d", srv.nextAuth.Add(1))
		srv.authMu.Lock()
		srv.prunePendingAuthLocked()
		srv.pendingAuth[authID] = &authPending{gate: cp.Gate, done: pe.Done(), created: time.Now()}
		srv.authMu.Unlock()
		return nil, SshOpenOut{AuthID: authID, Prompts: pe.Prompts}, nil
	}
	if err != nil {
		var of *OpenFailure
		var attempts []OpenAttempt
		if errors.As(err, &of) {
			attempts = of.Attempts
		}
		return nil, SshOpenOut{}, srv.openFailure(err, attempts, cp, !defaultTrue(p.NoDiagnose))
	}
	return nil, srv.finishOpen(opened, p.HostKeyPolicy), nil
}

// sshReconnect re-establishes a dead session with the credentials it was
// opened with, keeping the same session_id and name so the caller's bookkeeping
// stays valid. It is honest about what cannot come back: the remote shell is
// gone, so cwd, environment, background jobs and port forwards died with it.
func (srv *Server) sshReconnect(ctx context.Context, req *mcp.CallToolRequest, p SessionParams) (*mcp.CallToolResult, SshOpenOut, error) {
	s := srv.sessions.Find(p.SessionID)
	if s == nil {
		return nil, SshOpenOut{}, invalid(fmt.Sprintf("unknown session '%s'; call ssh_list or ssh_open first", p.SessionID))
	}
	params := s.ConnectParams()
	if params == nil {
		return nil, SshOpenOut{}, invalid(fmt.Sprintf("session %s was not opened through this server's tool layer, so its credentials are unknown; open a new one with ssh_open", s.ID))
	}
	if s.alive.Load() && !s.Shared.EOF() {
		return nil, SshOpenOut{}, invalid(fmt.Sprintf("session %s is still healthy — reconnecting would throw away a working shell. Close it first if you really mean to replace it", s.ID))
	}
	reason := s.DeathReason()
	if reason == "" {
		reason = "the session died"
	}
	oldID, oldName := s.ID, s.Name
	srv.sessions.Remove(oldID)
	s.Close()

	cp := *params
	cp.Name = oldName
	cp.Mode = s.Mode // keep the same policy; never silently widen it
	// MFA cannot be replayed without the user: a reconnect asks for a fresh
	// handshake against the stored credentials instead of stalling on prompts.
	cp.Gate = nil
	opened, err := Open(&cp, srv.sessions)
	if err != nil {
		var of *OpenFailure
		var attempts []OpenAttempt
		if errors.As(err, &of) {
			attempts = of.Attempts
		}
		return nil, SshOpenOut{}, srv.openFailure(err, attempts, &cp, true)
	}
	// Keep the identity the caller already knows.
	opened.Session.ID = oldID
	if oldName != "" {
		opened.Session.Name = oldName
	}
	out := srv.finishOpen(opened, "accept-new")
	out.Note = fmt.Sprintf("reconnected: the previous shell was lost (%s), so cwd, environment, background jobs and port forwards from it are gone; ssh_exec/history state does not carry over", reason)
	srv.audit.Log(oldID, "ssh_reconnect", map[string]any{"target": out.Target, "previous_death": reason})
	return nil, out, nil
}

// resolvedTarget returns the user@host:port ssh_open would actually dial, so
// session identity is compared after ~/.ssh/config resolution: server="prod"
// and host=<the same address> collapse onto one target.
func resolvedTarget(cp *ConnectParams) (string, error) {
	r, err := resolve(cp)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s@%s:%d", r.user, r.host, r.port), nil
}

// liveSessionForTarget finds a healthy session already talking to target.
func (srv *Server) liveSessionForTarget(target string) *Session {
	for _, s := range srv.sessions.List() {
		if s.Target == target && s.alive.Load() && !s.Shared.EOF() {
			return s
		}
	}
	return nil
}

// finishOpen registers an opened session and builds the tool output.
func (srv *Server) finishOpen(opened *Opened, policy string) SshOpenOut {
	srv.sessions.Insert(opened.Session)
	s := opened.Session
	srv.audit.Log(s.ID, "ssh_open", map[string]any{
		"target":          s.Target,
		"auth_method":     opened.AuthMethod,
		"host_key_policy": policy,
	})
	return SshOpenOut{
		SessionID:  s.ID,
		ShellKind:  s.Shell.String(),
		Target:     s.Target,
		AuthMethod: opened.AuthMethod,
		Name:       s.Name,
		Mode:       s.Mode.Label(),
		Attempts:   opened.Attempts,
	}
}

func (srv *Server) sshTaskList(ctx context.Context, req *mcp.CallToolRequest, p SshTaskListParams) (*mcp.CallToolResult, SshTaskListOut, error) {
	srv.tasksMu.Lock()
	srv.pruneTasksLocked()
	type row struct {
		id string
		e  *taskEntry
	}
	rows := make([]row, 0, len(srv.tasks))
	for id, e := range srv.tasks {
		rows = append(rows, row{id, e})
	}
	srv.tasksMu.Unlock()
	sort.Slice(rows, func(i, j int) bool {
		ni, _ := strconv.Atoi(strings.TrimPrefix(rows[i].id, "t"))
		nj, _ := strconv.Atoi(strings.TrimPrefix(rows[j].id, "t"))
		return ni < nj
	})
	out := SshTaskListOut{Tasks: []TaskSummary{}}
	for _, r := range rows {
		if p.SessionID != "" && r.e.sessionID != p.SessionID {
			continue
		}
		r.e.mu.Lock()
		status := "running"
		if r.e.done {
			if r.e.err != "" {
				status = "error"
			} else {
				status = "done"
			}
		}
		sum := TaskSummary{
			TaskID:    r.id,
			SessionID: r.e.sessionID,
			Status:    status,
			ElapsedMS: time.Since(r.e.started).Milliseconds(),
		}
		if r.e.result != nil && r.e.result.ExitCode != nil {
			code := *r.e.result.ExitCode
			sum.ExitCode = &code
		}
		r.e.mu.Unlock()
		out.Tasks = append(out.Tasks, sum)
	}
	return nil, out, nil
}

// prunePendingAuthLocked drops handshakes whose answer window has expired.
func (srv *Server) prunePendingAuthLocked() {
	cutoff := time.Now().Add(-authAnswerTimeout)
	for id, p := range srv.pendingAuth {
		if p.created.Before(cutoff) {
			delete(srv.pendingAuth, id)
		}
	}
}

// sshAuthAnswer completes a pending interactive-auth open.
func (srv *Server) sshAuthAnswer(ctx context.Context, req *mcp.CallToolRequest, p SshAuthAnswerParams) (*mcp.CallToolResult, SshOpenOut, error) {
	srv.authMu.Lock()
	srv.prunePendingAuthLocked()
	pending, ok := srv.pendingAuth[p.AuthID]
	if ok {
		delete(srv.pendingAuth, p.AuthID)
	}
	srv.authMu.Unlock()
	if !ok {
		return nil, SshOpenOut{}, invalid(fmt.Sprintf("unknown or expired auth_id '%s' (interactive auth handshakes expire after %s)", p.AuthID, authAnswerTimeout))
	}
	if len(p.Answers) == 0 {
		return nil, SshOpenOut{}, invalid("answers must not be empty")
	}
	select {
	case pending.gate.answersCh <- p.Answers:
	case <-time.After(5 * time.Second):
		return nil, SshOpenOut{}, internalMsg("auth handshake did not accept answers")
	}
	select {
	case r := <-pending.done:
		if r.err != nil {
			return nil, SshOpenOut{}, internalErr(r.err)
		}
		return nil, srv.finishOpen(r.opened, "interactive"), nil
	case <-ctx.Done():
		return nil, SshOpenOut{}, internalMsg("client went away while completing auth")
	case <-time.After(authAnswerTimeout + 30*time.Second):
		return nil, SshOpenOut{}, internalMsg("auth handshake did not complete in time")
	}
}

// ── ssh_close / ssh_list ────────────────────────────────────────────────────

func (srv *Server) sshClose(ctx context.Context, req *mcp.CallToolRequest, p SessionParams) (*mcp.CallToolResult, ClosedOut, error) {
	s := srv.sessions.Find(p.SessionID)
	if s == nil {
		return nil, ClosedOut{}, invalid(fmt.Sprintf("unknown session '%s'", p.SessionID))
	}
	s = srv.sessions.Remove(s.ID)
	s.Close()
	srv.audit.Log(s.ID, "ssh_close", map[string]any{})
	return nil, ClosedOut{Closed: true}, nil
}

func (srv *Server) sshList(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, ListOut, error) {
	srv.sessions.PruneDead()
	entries := []ListEntry{}
	for _, s := range srv.sessions.List() {
		entries = append(entries, ListEntry{
			SessionID: s.ID,
			Name:      s.Name,
			Target:    s.Target,
			ShellKind: s.Shell.String(),
			Alive:     s.alive.Load(),
			IdleSecs:  int64(time.Since(s.Shared.LastOutputAt()) / time.Second),
		})
	}
	return nil, ListOut{Sessions: entries}, nil
}

// ── servers registry tools ──────────────────────────────────────────────────

func (srv *Server) sshListServers(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, ListServersOut, error) {
	_, problem := LoadServersVerbose()
	out := ListServersOut{Servers: ListServerSummaries()}
	if problem != nil {
		out.LoadError = *problem
	}
	return nil, out, nil
}

func (srv *Server) sshAddServer(ctx context.Context, req *mcp.CallToolRequest, p SshAddServerParams) (*mcp.CallToolResult, AddServerOut, error) {
	if err := ValidateServerName(p.Name); err != nil {
		return nil, AddServerOut{}, invalid(err.Error())
	}
	if strings.TrimSpace(p.Host) == "" {
		return nil, AddServerOut{}, invalid("host must not be empty")
	}
	if p.Mode != "" && !map[string]bool{"unrestricted": true, "readonly": true, "restricted": true}[p.Mode] {
		return nil, AddServerOut{}, invalid(fmt.Sprintf("mode must be \"unrestricted\", \"readonly\", or \"restricted\", got '%s'", p.Mode))
	}
	overwritten, path, err := AddServer(p.Name, AddServerFields{
		Host:       p.Host,
		Port:       p.Port,
		User:       p.User,
		Password:   p.Password,
		PrivateKey: p.PrivateKey,
		Passphrase: p.Passphrase,
		ProxyJump:  p.ProxyJump,
		Mode:       p.Mode,
		Allow:      p.Allow,
	}, p.Overwrite != nil && *p.Overwrite)
	if err != nil {
		return nil, AddServerOut{}, invalid(err.Error())
	}
	srv.audit.Log("config", "ssh_add_server", map[string]any{"name": p.Name, "path": path, "overwritten": overwritten})
	return nil, AddServerOut{Name: p.Name, Path: path, Overwritten: overwritten}, nil
}

// ── ssh_shell family ────────────────────────────────────────────────────────

func (srv *Server) sshShell(ctx context.Context, req *mcp.CallToolRequest, p SshShellParams) (*mcp.CallToolResult, *SshShellOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, nil, err
	}
	out, _, err := srv.runCore(s, p.Command,
		time.Duration(int64Or(&p.TimeoutMS, 30000))*time.Millisecond,
		int64Or(&p.MaxOutputBytes, 65536),
		defaultTrue(p.StripANSI), true, nil)
	if err != nil {
		return nil, nil, err
	}
	return nil, out, nil
}

// addTask registers a task entry and returns its id. Finished entries are
// pruned here so a long-lived server does not accumulate one per command.
func (srv *Server) addTask(sessionID string) (string, *taskEntry) {
	taskID := fmt.Sprintf("t%d", srv.nextTask.Add(1))
	entry := &taskEntry{sessionID: sessionID, started: time.Now(), cancel: make(chan struct{})}
	srv.tasksMu.Lock()
	srv.pruneTasksLocked()
	srv.tasks[taskID] = entry
	srv.tasksMu.Unlock()
	return taskID, entry
}

// pruneTasksLocked drops finished tasks older than the retention window.
// Caller holds tasksMu.
func (srv *Server) pruneTasksLocked() {
	const retention = 15 * time.Minute
	cutoff := time.Now().Add(-retention)
	for id, e := range srv.tasks {
		e.mu.Lock()
		done, doneAt := e.done, e.doneAt
		e.mu.Unlock()
		if done && !doneAt.IsZero() && doneAt.Before(cutoff) {
			delete(srv.tasks, id)
		}
	}
}

func (srv *Server) sshShellAsync(ctx context.Context, req *mcp.CallToolRequest, p SshShellAsyncParams) (*mcp.CallToolResult, SshShellAsyncOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, SshShellAsyncOut{}, err
	}
	if s.Shell != ShellPosix {
		return nil, SshShellAsyncOut{}, invalid(fmt.Sprintf("ssh_shell_async requires a POSIX-like shell (this session is %s); use ssh_exec for one-shot commands or ssh_type + ssh_expect for interactive work", s.Shell))
	}
	taskID, entry := srv.addTask(s.ID)
	go func() {
		out, _, err := srv.runCore(s, p.Command,
			time.Duration(int64Or(&p.TimeoutMS, 600000))*time.Millisecond,
			int64Or(&p.MaxOutputBytes, 65536),
			defaultTrue(p.StripANSI), false, entry.cancel)
		if err != nil {
			entry.fail(err.Error())
			return
		}
		entry.complete(out)
	}()
	return nil, SshShellAsyncOut{TaskID: taskID}, nil
}

func (srv *Server) sshTaskStatus(ctx context.Context, req *mcp.CallToolRequest, p SshTaskStatusParams) (*mcp.CallToolResult, SshTaskStatusOut, error) {
	deadline := time.Now().Add(time.Duration(p.WaitMS) * time.Millisecond)
	for {
		srv.tasksMu.Lock()
		entry, ok := srv.tasks[p.TaskID]
		srv.tasksMu.Unlock()
		if !ok {
			return nil, SshTaskStatusOut{}, invalid(fmt.Sprintf("unknown task '%s' (from ssh_shell_async)", p.TaskID))
		}
		entry.mu.Lock()
		if entry.done {
			out := SshTaskStatusOut{Session: entry.sessionID, ElapsedMS: time.Since(entry.started).Milliseconds()}
			if entry.err != "" {
				out.Status = "error"
				out.Error = entry.err
			} else {
				out.Status = "done"
				out.Output = entry.result.Output
				out.ExitCode = entry.result.ExitCode
				out.TimedOut = &entry.result.TimedOut
			}
			entry.mu.Unlock()
			return nil, out, nil
		}
		sessionID, started := entry.sessionID, entry.started
		entry.mu.Unlock()
		if !time.Now().Before(deadline) {
			return nil, SshTaskStatusOut{Status: "running", Session: sessionID, ElapsedMS: time.Since(started).Milliseconds()}, nil
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			return nil, SshTaskStatusOut{Status: "running"}, nil
		}
	}
}

func (srv *Server) sshTaskCancel(ctx context.Context, req *mcp.CallToolRequest, p SshTaskCancelParams) (*mcp.CallToolResult, SshTaskCancelOut, error) {
	srv.tasksMu.Lock()
	entry, ok := srv.tasks[p.TaskID]
	srv.tasksMu.Unlock()
	if !ok {
		return nil, SshTaskCancelOut{}, invalid(fmt.Sprintf("unknown task '%s'", p.TaskID))
	}
	entry.mu.Lock()
	if entry.done {
		entry.mu.Unlock()
		return nil, SshTaskCancelOut{Cancelled: false}, nil
	}
	entry.cancelled = true
	entry.done = true
	entry.err = "cancelled"
	sessionID := entry.sessionID
	entry.mu.Unlock()
	// The runner performs the interrupt: only it knows the marker token whose
	// scaffold the tty flush destroyed, so only it can re-arm the shell and free
	// the lock. A promoted/async task that is still running reacts within a tick.
	entry.signalCancel()
	srv.audit.Log(sessionID, "ssh_task_cancel", map[string]any{"task_id": p.TaskID})
	return nil, SshTaskCancelOut{Cancelled: true}, nil
}

// ── ssh_exec ────────────────────────────────────────────────────────────────

func (srv *Server) sshExec(ctx context.Context, req *mcp.CallToolRequest, p SshExecParams) (*mcp.CallToolResult, SshExecOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, SshExecOut{}, err
	}
	if blocked, reason := s.Mode.Check(p.Command); blocked {
		return nil, SshExecOut{}, invalid(reason)
	}
	timeout := time.Duration(int64Or(&p.TimeoutMS, 30000)) * time.Millisecond
	maxOut := int64Or(&p.MaxOutputBytes, 65536)
	sess, err := s.Client.NewSession()
	if err != nil {
		return nil, SshExecOut{}, internalErr(err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		sess.Close()
		return nil, SshExecOut{}, internalErr(err)
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		sess.Close()
		return nil, SshExecOut{}, internalErr(err)
	}
	if err := sess.Start(p.Command); err != nil {
		sess.Close()
		return nil, SshExecOut{}, internalErr(err)
	}
	var outBuf, errBuf []byte
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); outBuf, _ = io.ReadAll(stdout) }()
	go func() { defer wg.Done(); errBuf, _ = io.ReadAll(stderr) }()
	waitDone := make(chan error, 1)
	go func() { waitDone <- sess.Wait() }()
	timedOut := false
	var waitErr error
	select {
	case waitErr = <-waitDone:
	case <-time.After(timeout):
		timedOut = true
		sess.Close()
		<-waitDone
	}
	wg.Wait()
	truncated := int64(len(outBuf)) > maxOut || int64(len(errBuf)) > maxOut
	var exitCode *int64
	if !timedOut {
		var ee *ssh.ExitError
		var em *ssh.ExitMissingError
		switch {
		case errors.As(waitErr, &ee):
			code := int64(ee.ExitStatus())
			exitCode = &code
		case errors.As(waitErr, &em):
			// Server omitted exit status.
		case waitErr == nil:
			code := int64(0)
			exitCode = &code
		}
	}
	// GBK targets (Windows cmd.exe cp936): transcode before cleaning so
	// truncation and stripping operate on valid UTF-8.
	if strings.EqualFold(p.Encoding, "gbk") {
		outBuf = decodeGBK(outBuf)
		errBuf = decodeGBK(errBuf)
	}
	clean := func(b []byte) string {
		str := strings.TrimRightFunc(string(b), unicode.IsSpace)
		if defaultTrue(p.StripANSI) {
			str = stripANSI(str)
		}
		return tailChars(str, int(maxOut))
	}
	srv.audit.Log(s.ID, "ssh_exec", map[string]any{
		"command":   p.Command,
		"exit_code": exitCode,
		"timed_out": timedOut,
	})
	return nil, SshExecOut{
		Stdout:    clean(outBuf),
		Stderr:    clean(errBuf),
		ExitCode:  exitCode,
		TimedOut:  timedOut,
		Truncated: truncated,
	}, nil
}

// ── keyboard / signals ──────────────────────────────────────────────────────

func (srv *Server) sshType(ctx context.Context, req *mcp.CallToolRequest, p SshTypeParams) (*mcp.CallToolResult, SeqOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, SeqOut{}, err
	}
	if !lockWithin(&s.ioMu, shellLockWait) {
		return nil, SeqOut{}, internalMsg(tagf(CodeShellBusy,
			"session %s is busy: another command holds the shell (see ssh_task_list). Typing now would inject text into the running process", s.ID))
	}
	defer s.ioMu.Unlock()
	if err := s.Write([]byte(p.Text)); err != nil {
		return nil, SeqOut{}, internalErr(err)
	}
	srv.audit.Log(s.ID, "ssh_type", map[string]any{"chars": len(p.Text)})
	return nil, SeqOut{Seq: s.Shared.Seq(), StreamOffset: s.Shared.EndOffset()}, nil
}

func (srv *Server) sshPress(ctx context.Context, req *mcp.CallToolRequest, p SshPressParams) (*mcp.CallToolResult, SeqOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, SeqOut{}, err
	}
	b, err := MapKey(p.Key)
	if err != nil {
		return nil, SeqOut{}, invalid(err.Error())
	}
	if !lockWithin(&s.ioMu, shellLockWait) {
		return nil, SeqOut{}, internalMsg(tagf(CodeShellBusy,
			"session %s is busy: another command holds the shell; a key sent now would go to that process instead of a prompt", s.ID))
	}
	defer s.ioMu.Unlock()
	if err := s.Write(b); err != nil {
		return nil, SeqOut{}, internalErr(err)
	}
	srv.audit.Log(s.ID, "ssh_press", map[string]any{"key": p.Key})
	return nil, SeqOut{Seq: s.Shared.Seq(), StreamOffset: s.Shared.EndOffset()}, nil
}

func (srv *Server) sshSignal(ctx context.Context, req *mcp.CallToolRequest, p SshSignalParams) (*mcp.CallToolResult, SentOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, SentOut{}, err
	}
	var sig ssh.Signal
	switch strings.ToLower(p.Signal) {
	case "sigint":
		sig = ssh.SIGINT
	case "sigquit":
		sig = ssh.SIGQUIT
	case "sigterm":
		sig = ssh.SIGTERM
	case "sigkill":
		sig = ssh.SIGKILL
	case "sighup":
		sig = ssh.SIGHUP
	case "sigtstp":
		sig = ssh.Signal("TSTP")
	default:
		return nil, SentOut{}, invalid(fmt.Sprintf("unknown signal '%s' (sigint|sigquit|sigterm|sigkill|sighup|sigtstp)", p.Signal))
	}
	// A signal is an SSH protocol request, not PTY input: it must be sendable
	// while another command holds the shell, because interrupting a stuck
	// command is exactly when it is needed.
	if err := s.Channel.Signal(sig); err != nil {
		return nil, SentOut{}, internalErr(err)
	}
	srv.audit.Log(s.ID, "ssh_signal", map[string]any{"signal": p.Signal})
	return nil, SentOut{Sent: true}, nil
}

// ── expect / screen / ready ─────────────────────────────────────────────────

func (srv *Server) sshExpect(ctx context.Context, req *mcp.CallToolRequest, p SshExpectParams) (*mcp.CallToolResult, SshExpectOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, SshExpectOut{}, err
	}
	re, err := regexp.Compile(p.Pattern)
	if err != nil {
		return nil, SshExpectOut{}, invalid(fmt.Sprintf("invalid regex: %v", err))
	}
	screenMode := false
	switch p.Mode {
	case "", "stream":
	case "screen":
		screenMode = true
	default:
		return nil, SshExpectOut{}, invalid(fmt.Sprintf("mode must be \"stream\" or \"screen\", got '%s'", p.Mode))
	}
	start := s.Shared.EndOffset()
	if p.FromOffset != nil {
		start = *p.FromOffset
	}
	maxBytes := int64Or(&p.MaxBytes, 65536)
	deadline := time.Now().Add(time.Duration(int64Or(&p.TimeoutMS, 10000)) * time.Millisecond)
	haystack := func() string {
		if screenMode {
			s.Shared.mu.Lock()
			defer s.Shared.mu.Unlock()
			return screenText(s.Shared.st.parser)
		}
		b, _, _ := s.Shared.ReadStream(start)
		return string(b)
	}
	for {
		hay := haystack()
		if loc := re.FindStringSubmatchIndex(hay); loc != nil {
			// loc[0:2] is the whole match; capture groups start at index 2.
			groups := []string{}
			for i := 2; i+1 < len(loc); i += 2 {
				if loc[i] < 0 {
					groups = append(groups, "")
				} else {
					groups = append(groups, hay[loc[i]:loc[i+1]])
				}
			}
			text := hay
			if !screenMode {
				text = hay[:loc[1]]
			}
			return nil, SshExpectOut{Matched: true, Text: text, Captures: groups}, nil
		}
		if s.Shared.EOF() {
			return nil, SshExpectOut{Matched: false, Text: tailChars(hay, int(maxBytes)), Captures: []string{}}, nil
		}
		if remaining := time.Until(deadline); remaining > 0 {
			waitNotify(s.Shared, remaining)
		} else {
			hay := haystack()
			return nil, SshExpectOut{Matched: false, Text: tailChars(hay, int(maxBytes)), Captures: []string{}, TimedOut: true}, nil
		}
	}
}

func (srv *Server) sshScreen(ctx context.Context, req *mcp.CallToolRequest, p SshScreenParams) (*mcp.CallToolResult, SshScreenOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, SshScreenOut{}, err
	}
	var mode WaitMode
	switch p.Wait {
	case "", "none":
		mode = WaitNone
	case "change":
		mode = WaitChange
	case "quiet":
		mode = WaitQuiet
	default:
		return nil, SshScreenOut{}, invalid(fmt.Sprintf("wait must be \"none\"|\"change\"|\"quiet\", got '%s'", p.Wait))
	}
	screen, seq, idle, timedOut := waitScreen(s.Shared, p.SinceSeq, mode,
		time.Duration(int64Or(&p.SettleMS, 250))*time.Millisecond,
		time.Duration(int64Or(&p.TimeoutMS, 10000))*time.Millisecond)
	if p.TailLines != nil && *p.TailLines > 0 {
		lines := strings.Split(screen, "\n")
		n := *p.TailLines
		if n < len(lines) {
			lines = lines[len(lines)-n:]
		}
		screen = strings.Join(lines, "\n")
	}
	return nil, SshScreenOut{Screen: screen, Seq: seq, IdleMS: idle.Milliseconds(), TimedOut: timedOut}, nil
}

func (srv *Server) sshReady(ctx context.Context, req *mcp.CallToolRequest, p SshReadyParams) (*mcp.CallToolResult, SshReadyOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, SshReadyOut{}, err
	}
	if !lockWithin(&s.ioMu, shellLockWait) {
		return nil, SshReadyOut{Ready: false, Detail: "the shell is busy (a command or a promoted task holds it); use ssh_task_list"}, nil
	}
	defer s.ioMu.Unlock()
	start := s.Shared.EndOffset()
	tok := randToken()
	probeTimeout := time.Duration(int64Or(&p.ProbeTimeoutMS, 2000)) * time.Millisecond
	var probe, needle []byte
	switch s.Shell {
	case ShellPowerShell:
		probe = []byte(fmt.Sprintf("echo ('__SPM_RDY_' + '%s')\r", tok))
		needle = []byte(fmt.Sprintf("__SPM_RDY_%s", tok))
	case ShellCmd:
		probe = []byte("ver\r")
		needle = []byte("Windows")
	default: // Posix and Unknown
		probe = []byte(fmt.Sprintf(" printf '__SPM_RDY_%%s__\\n' %s\n", tok))
		needle = []byte(fmt.Sprintf("__SPM_RDY_%s", tok))
	}
	if err := s.Write(probe); err != nil {
		return nil, SshReadyOut{}, internalErr(err)
	}
	ready := waitStreamContains(s.Shared, start, needle, probeTimeout)
	return nil, SshReadyOut{Ready: ready}, nil
}

// ── file tools ──────────────────────────────────────────────────────────────

func (srv *Server) fileRead(ctx context.Context, req *mcp.CallToolRequest, p FileReadParams) (*mcp.CallToolResult, FileReadOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, FileReadOut{}, err
	}
	out, err := sftpGuarded(s, func(sc *sftp.Client) (FileReadOut, error) {
		real := realPath(sc, p.Path)
		fi, err := sc.Stat(real)
		if err != nil {
			return FileReadOut{}, invalid(fmt.Sprintf("cannot stat %s: %v", real, err))
		}
		fp := Fingerprint{Size: uint64(fi.Size()), Mtime: uint32(fi.ModTime().Unix())}
		f, err := sc.Open(real)
		if err != nil {
			return FileReadOut{}, internalErr(err)
		}
		defer f.Close()
		limit := int64Or(&p.Limit, 262144)
		buf := make([]byte, limit)
		got := int64(0)
		for got < limit {
			n, err := f.ReadAt(buf[got:limit], p.Offset+got)
			got += int64(n)
			if err != nil {
				break
			}
		}
		content := buf[:got]
		if !utf8.Valid(content) {
			return FileReadOut{}, invalid(fmt.Sprintf("%s is not valid UTF-8 (binary file); use ssh_download", real))
		}
		s.Coverage(real).Record(uint64(p.Offset), uint64(p.Offset)+uint64(got), fp)
		return FileReadOut{
			Content: string(content),
			Size:    int64(fp.Size),
			EOF:     p.Offset+got >= int64(fp.Size),
		}, nil
	})
	if err != nil {
		return nil, FileReadOut{}, err
	}
	return nil, out, nil
}

func (srv *Server) fileWrite(ctx context.Context, req *mcp.CallToolRequest, p FileWriteParams) (*mcp.CallToolResult, FileWriteOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, FileWriteOut{}, err
	}
	if err := checkMutation(s, "file_write"); err != nil {
		return nil, FileWriteOut{}, err
	}
	overwrite := true
	switch p.Mode {
	case "", "overwrite":
	case "append":
		overwrite = false
	default:
		return nil, FileWriteOut{}, invalid(fmt.Sprintf("mode must be \"overwrite\" or \"append\", got '%s'", p.Mode))
	}
	out, err := sftpGuarded(s, func(sc *sftp.Client) (FileWriteOut, error) {
		real := realPath(sc, p.Path)
		pathLock := s.WriteLockFor(real)
		pathLock.Lock()
		defer pathLock.Unlock()
		if overwrite {
			if fi, err := sc.Stat(real); err == nil {
				if fi.IsDir() {
					return FileWriteOut{}, invalid(fmt.Sprintf("%s is a directory; specify a full file path", real))
				}
				fp := Fingerprint{Size: uint64(fi.Size()), Mtime: uint32(fi.ModTime().Unix())}
				if fp.Size > 0 {
					if err := guardCheck(s, real, fp, "file_write"); err != nil {
						return FileWriteOut{}, err
					}
				}
			}
		}
		var f *sftp.File
		var err error
		if overwrite {
			f, err = sc.Create(real)
			if err != nil {
				return FileWriteOut{}, createError(err, real)
			}
		} else {
			// CREAT|APPEND|WRITE: create-if-missing, writes forced to end.
			f, err = sc.OpenFile(real, os.O_CREATE|os.O_APPEND|os.O_WRONLY)
			if err != nil {
				return FileWriteOut{}, createError(err, real)
			}
		}
		if _, err := f.Write([]byte(p.Content)); err != nil {
			f.Close()
			return FileWriteOut{}, internalErr(err)
		}
		_ = f.Sync()
		if err := f.Close(); err != nil {
			return FileWriteOut{}, internalErr(err)
		}
		srv.audit.Log(s.ID, "file_write", map[string]any{"path": real, "mode": p.Mode, "bytes": len(p.Content)})
		return FileWriteOut{BytesWritten: int64(len(p.Content))}, nil
	})
	if err != nil {
		return nil, FileWriteOut{}, err
	}
	return nil, out, nil
}

// decodeGBK converts GBK (cp936) output to UTF-8, keeping the raw bytes
// when the input is not valid GBK.
func decodeGBK(b []byte) []byte {
	if utf8.Valid(b) {
		return b // already UTF-8 (or ASCII); GBK decoders would mangle it
	}
	out, err := simplifiedchinese.GBK.NewDecoder().Bytes(b)
	if err != nil {
		return b
	}
	return out
}

// readSFTPFile reads a remote file whole via SFTP.
func readSFTPFile(sc *sftp.Client, path string) ([]byte, error) {
	f, err := sc.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func (srv *Server) fileMkdir(ctx context.Context, req *mcp.CallToolRequest, p FileMkdirParams) (*mcp.CallToolResult, FileMkdirOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, FileMkdirOut{}, err
	}
	if err := checkMutation(s, "file_mkdir"); err != nil {
		return nil, FileMkdirOut{}, err
	}
	out, err := sftpGuarded(s, func(sc *sftp.Client) (FileMkdirOut, error) {
		real := realPath(sc, p.Path)
		if fi, err := sc.Stat(real); err == nil && fi.IsDir() {
			return FileMkdirOut{Made: false}, nil // already exists: idempotent
		}
		if p.Parents {
			if err := sc.MkdirAll(real); err != nil {
				return FileMkdirOut{}, createError(err, real)
			}
		} else {
			if err := sc.Mkdir(real); err != nil {
				return FileMkdirOut{}, createError(err, real)
			}
		}
		srv.audit.Log(s.ID, "file_mkdir", map[string]any{"path": real, "parents": p.Parents})
		return FileMkdirOut{Made: true}, nil
	})
	if err != nil {
		return nil, FileMkdirOut{}, err
	}
	return nil, out, nil
}

func (srv *Server) fileList(ctx context.Context, req *mcp.CallToolRequest, p FileListParams) (*mcp.CallToolResult, FileListOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, FileListOut{}, err
	}
	out, err := sftpGuarded(s, func(sc *sftp.Client) (FileListOut, error) {
		real := realPath(sc, p.Path)
		fi, err := sc.Stat(real)
		if err != nil {
			return FileListOut{}, invalid(fmt.Sprintf("cannot stat %s: %v", real, err))
		}
		if !fi.IsDir() {
			return FileListOut{}, invalid(fmt.Sprintf("%s is not a directory", real))
		}
		infos, err := sc.ReadDir(real)
		if err != nil {
			return FileListOut{}, internalErr(err)
		}
		entries := make([]FileListEntry, 0, len(infos))
		for _, info := range infos {
			entries = append(entries, FileListEntry{
				Name:  info.Name(),
				Size:  info.Size(),
				Mtime: info.ModTime().Unix(),
				IsDir: info.IsDir(),
				Mode:  info.Mode().String(),
			})
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
		return FileListOut{Entries: entries}, nil
	})
	if err != nil {
		return nil, FileListOut{}, err
	}
	return nil, out, nil
}

func (srv *Server) fileStat(ctx context.Context, req *mcp.CallToolRequest, p FileStatParams) (*mcp.CallToolResult, FileStatOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, FileStatOut{}, err
	}
	out, err := sftpGuarded(s, func(sc *sftp.Client) (FileStatOut, error) {
		real := realPath(sc, p.Path)
		fi, err := sc.Stat(real)
		if err != nil {
			return FileStatOut{}, invalid(fmt.Sprintf("cannot stat %s: %v", real, err))
		}
		return FileStatOut{
			Size:  fi.Size(),
			Mtime: fi.ModTime().Unix(),
			IsDir: fi.IsDir(),
			Mode:  fi.Mode().String(),
		}, nil
	})
	if err != nil {
		return nil, FileStatOut{}, err
	}
	return nil, out, nil
}

// createError wraps SFTP create/open failures: name the missing parent
// directory when that is the actual cause.
func createError(err error, real string) error {
	// pkg/sftp normalises SSH_FX_NO_SUCH_FILE to os.ErrNotExist; keep the
	// StatusError check for servers/paths that return it un-normalised.
	var se *sftp.StatusError
	isNoSuch := errors.Is(err, os.ErrNotExist) ||
		(errors.As(err, &se) && se.FxCode() == sftp.ErrSSHFxNoSuchFile) ||
		strings.Contains(strings.ToLower(err.Error()), "no such file")
	if isNoSuch {
		if i := strings.LastIndex(real, "/"); i > 0 {
			return invalid(fmt.Sprintf("cannot create %s: parent directory does not exist (%s)", real, real[:i]))
		}
	}
	return internalErr(err)
}

func (srv *Server) fileEdit(ctx context.Context, req *mcp.CallToolRequest, p FileEditParams) (*mcp.CallToolResult, FileEditOut, error) {
	if p.OldString == "" {
		return nil, FileEditOut{}, invalid("old_string must not be empty")
	}
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, FileEditOut{}, err
	}
	if err := checkMutation(s, "file_edit"); err != nil {
		return nil, FileEditOut{}, err
	}
	out, err := sftpGuarded(s, func(sc *sftp.Client) (FileEditOut, error) {
		real := realPath(sc, p.Path)
		pathLock := s.WriteLockFor(real)
		pathLock.Lock()
		defer pathLock.Unlock()
		fi, err := sc.Stat(real)
		if err != nil {
			return FileEditOut{}, invalid(fmt.Sprintf("cannot stat %s: %v", real, err))
		}
		fp := Fingerprint{Size: uint64(fi.Size()), Mtime: uint32(fi.ModTime().Unix())}
		if fp.Size > 16*1024*1024 {
			return FileEditOut{}, invalid(fmt.Sprintf("%s is too large for file_edit (16 MiB cap); use ssh_shell with sed instead", real))
		}
		data, err := readSFTPFile(sc, real)
		if err != nil {
			return FileEditOut{}, internalErr(err)
		}
		if !utf8.Valid(data) {
			return FileEditOut{}, invalid(fmt.Sprintf("%s is not valid UTF-8; file_edit is text-only", real))
		}
		content := string(data)
		var matches []int
		for i := 0; i+len(p.OldString) <= len(content); {
			j := strings.Index(content[i:], p.OldString)
			if j < 0 {
				break
			}
			matches = append(matches, i+j)
			i = i + j + 1
		}
		if len(matches) == 0 {
			return FileEditOut{}, invalid(fmt.Sprintf("old_string not found in %s", real))
		}
		if len(matches) > 1 && !p.ReplaceAll {
			return FileEditOut{}, invalid(fmt.Sprintf("old_string matches %d times in %s; pass replace_all=true or include more surrounding context", len(matches), real))
		}
		// Read-before-write guard: matched byte ranges must be read-covered
		// under the current fingerprint; replace_all = full-file coverage.
		cov := s.Coverage(real)
		var missing []interval
		if p.ReplaceAll {
			missing = cov.Missing(interval{0, fp.Size, fp}, fp)
		} else {
			for _, i := range matches {
				missing = append(missing, cov.Missing(interval{uint64(i), uint64(i + len(p.OldString)), fp}, fp)...)
			}
		}
		if len(missing) > 0 {
			ranges := make([]string, len(missing))
			for i, g := range missing {
				ranges[i] = fmt.Sprintf("[%d, %d)", g.start, g.end)
			}
			return FileEditOut{}, invalid(fmt.Sprintf("file_edit denied: matched region of %s not covered by prior file_read (missing %s) or changed since read; read the region you intend to edit first", real, strings.Join(ranges, ", ")))
		}
		first := matches[0]
		var newContent string
		if p.ReplaceAll {
			newContent = strings.ReplaceAll(content, p.OldString, p.NewString)
		} else {
			newContent = strings.Replace(content, p.OldString, p.NewString, 1)
		}
		// Publish by rename: a failed write must leave the file as it was.
		tmp := tempSibling(real)
		f, err := sc.Create(tmp)
		if err != nil {
			return FileEditOut{}, createError(err, real)
		}
		if _, err := f.Write([]byte(newContent)); err != nil {
			f.Close()
			_ = sc.Remove(tmp)
			return FileEditOut{}, internalErr(err)
		}
		_ = f.Sync()
		if err := f.Close(); err != nil {
			_ = sc.Remove(tmp)
			return FileEditOut{}, internalErr(err)
		}
		if _, err := publishTemp(sc, tmp, real); err != nil {
			_ = sc.Remove(tmp)
			return FileEditOut{}, internalErr(fmt.Errorf("edit could not be published to %s: %w (the file is unchanged)", real, err))
		}
		// Context: ±2 lines around the first replacement in the NEW content.
		lines := strings.Split(newContent, "\n")
		hitLine := len(strings.Split(newContent[:first], "\n")) - 1
		if hitLine < 0 {
			hitLine = 0
		}
		lo := hitLine - 2
		if lo < 0 {
			lo = 0
		}
		hi := hitLine + 3
		if hi > len(lines) {
			hi = len(lines)
		}
		ctxLines := strings.Join(lines[lo:hi], "\n")
		srv.audit.Log(s.ID, "file_edit", map[string]any{"path": real, "replacements": len(matches), "replace_all": p.ReplaceAll})
		return FileEditOut{Replacements: int64(len(matches)), Context: ctxLines}, nil
	})
	if err != nil {
		return nil, FileEditOut{}, err
	}
	return nil, out, nil
}

func (srv *Server) sshUpload(ctx context.Context, req *mcp.CallToolRequest, p TransferParams) (*mcp.CallToolResult, TransferOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, TransferOut{}, err
	}
	if err := checkMutation(s, "ssh_upload"); err != nil {
		return nil, TransferOut{}, err
	}
	mode, err := parseVerify(p.Verify)
	if err != nil {
		return nil, TransferOut{}, err
	}
	local, err := os.Open(p.LocalPath)
	if err != nil {
		return nil, TransferOut{}, invalid(fmt.Sprintf("cannot open local file %s: %v", p.LocalPath, err))
	}
	defer local.Close()
	st, err := local.Stat()
	if err != nil {
		return nil, TransferOut{}, invalid(fmt.Sprintf("cannot stat local file %s: %v", p.LocalPath, err))
	}
	if st.IsDir() {
		return nil, TransferOut{}, invalid(fmt.Sprintf("%s is a directory; upload one file at a time", p.LocalPath))
	}
	size := st.Size()
	var localSum string
	if mode == verifySHA256 {
		if localSum, err = sha256Local(p.LocalPath); err != nil {
			return nil, TransferOut{}, internalErr(err)
		}
	}
	out, err := sftpGuardedTransfer(s, size, "upload", func(sc *sftp.Client, prog *sftpProgress) (TransferOut, error) {
		real := realPath(sc, p.RemotePath)
		pathLock := s.WriteLockFor(real)
		pathLock.Lock()
		defer pathLock.Unlock()
		if fi, statErr := sc.Stat(real); statErr == nil {
			if fi.IsDir() {
				return TransferOut{}, invalid(fmt.Sprintf("%s is a directory; specify a full file path", real))
			}
			fp := fileFingerprint(fi)
			if fp.Size > 0 {
				if err := guardCheck(s, real, fp, "ssh_upload"); err != nil {
					return TransferOut{}, err
				}
			}
		}
		// One attempt can die on a bad link. Retrying inside the same call is what
		// turns a dropped transfer into a slow one instead of an error: each
		// retry resumes from the prefix the server acknowledged.
		var lastErr error
		for attempt := 1; attempt <= transferAttempts; attempt++ {
			if attempt > 1 {
				if aliveErr := s.CheckAlive(); aliveErr != nil {
					// The session is gone: no retry can help, and the
					// diagnosis names the layer that failed.
					return TransferOut{}, aliveErr
				}
				time.Sleep(retryBackoff(attempt))
				// The old client may be poisoned (pending requests, a dead
				// channel): drop it and let the next attempt build a clean one.
				sftpResetClient(s, sc)
				fresh, sftpErr := s.SFTP()
				if sftpErr != nil {
					return TransferOut{}, sftpErr
				}
				sc = fresh
			}
			res, retryable, err := srv.uploadStaged(s, sc, prog, real, local, size, mode, localSum, retryWorkers(attempt))
			if err == nil {
				res.Attempts = attempt
				srv.audit.Log(s.ID, "ssh_upload", map[string]any{
					"local_path": p.LocalPath, "remote_path": real, "bytes": res.Bytes,
					"resumed_from": res.ResumedFrom, "attempts": attempt,
					"verified": res.Verified, "verify": res.Verify, "atomic": res.Atomic,
				})
				return res, nil
			}
			lastErr = err
			if !retryable {
				return TransferOut{}, err
			}
		}
		return TransferOut{}, lastErr
	})
	if err != nil {
		return nil, TransferOut{}, err
	}
	return nil, out, nil
}

// uploadStaged performs ONE attempt: stage, stream, verify, publish. retryable
// reports whether the failure left a stage a fresh attempt could continue (a
// transport failure) rather than a property of the request itself.
func (srv *Server) uploadStaged(s *Session, sc *sftp.Client, prog *sftpProgress,
	real string, local *os.File, size int64, mode, localSum string, workers int) (TransferOut, bool, error) {

	// Write beside the target, publish by rename: a failed or truncated
	// transfer can never destroy the working file it was replacing. The
	// staging name is deterministic and carries a marker naming its source,
	// so a retry continues what landed and never merges bytes from another
	// file.
	staged := stagingSibling(real)
	meta, err := sourceMeta(local, size)
	if err != nil {
		return TransferOut{}, false, internalErr(err)
	}
	// Judge the staging file against THIS source before stamping it: writing
	// the marker first would make every stage look like it belongs to the file
	// being uploaded.
	resumed := resumeOffset(sc, staged, meta)
	if err := writeTransferMeta(sc, staged, meta); err != nil {
		return TransferOut{}, false, internalErr(fmt.Errorf("cannot record the staging marker for %s: %w", real, err))
	}
	remote, err := sc.OpenFile(staged, os.O_RDWR|os.O_CREATE)
	if err != nil {
		return TransferOut{}, false, createError(err, real)
	}
	if resumed > 0 {
		// Cut any tail a previous attempt left past its acknowledged prefix,
		// so the bytes this attempt appends are contiguous.
		if err := remote.Truncate(resumed); err != nil {
			remote.Close()
			return TransferOut{}, false, internalErr(fmt.Errorf("cannot resume %s at byte %d: %w", real, resumed, err))
		}
	} else if err := remote.Truncate(0); err != nil {
		// Nothing to resume from: make sure a stage of unknown provenance is
		// not still under the file we are about to write from byte zero.
		remote.Close()
		return TransferOut{}, false, internalErr(fmt.Errorf("cannot reset the staged copy of %s: %w", real, err))
	}
	sent, copyErr := writeStaged(remote, local, size, resumed, workers, prog)
	written := resumed + sent
	safe := written
	if closeErr := remote.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		// The staged file may hold acknowledged pages past the gap; cut it back
		// to the contiguous prefix so the next attempt resumes from a point
		// that is provably the file's own bytes. Shrink only: an SFTP truncate
		// to a larger size would extend the stage with zeros, which a later
		// resume would trust.
		if stored := stagedBytes(sc, staged); stored > safe {
			_ = sc.Truncate(staged, safe)
		}
		return TransferOut{}, true, internalErr(fmt.Errorf(
			"upload to %s failed after %d of %d bytes: %w (nothing was published; the destination file is untouched, and the %d bytes staged in %s are kept — retry ssh_upload to resume from there)",
			real, safe, size, copyErr, safe, staged))
	}
	// What the server actually stored decides whether this attempt is a short
	// write: some servers accept a WRITE, keep less than they were given, and
	// report success. A short tail is resumable; only a full-size copy that
	// fails its digest is proven bad.
	if stagedNow := stagedBytes(sc, staged); stagedNow != size {
		return TransferOut{}, true, internalMsg(tagf(CodeShortWrite,
			"upload staged %d of %d bytes for %s, but the server stored only %d of them (the server accepted the stream and did not keep all of it). Nothing was published, the destination file is untouched, and the staged copy %s is kept — retry ssh_upload to resume from %d bytes",
			written, size, real, stagedNow, staged, stagedNow))
	}
	// Verify the staged copy BEFORE publishing: a transfer that cannot prove
	// itself must not replace the working file at all.
	verifyMode, note, verr := verifyStaged(s, sc, staged, size, mode, localSum)
	if verr != nil {
		_ = sc.Remove(staged)
		_ = sc.Remove(stagingMetaPath(staged))
		return TransferOut{}, false, internalMsg(tagf(CodeUnverified,
			"upload did not publish %s: %v (the destination file is untouched; the staged copy was proven bad and discarded)", real, verr))
	}
	atomicPublish, pubErr := publishTemp(sc, staged, real)
	if pubErr != nil {
		return TransferOut{}, false, internalErr(fmt.Errorf(
			"upload wrote %d verified bytes but could not publish them to %s: %w (nothing was published; the destination file is untouched, and the verified copy is kept at %s — retry to finish without re-transferring)",
			written, real, pubErr, staged))
	}
	_ = sc.Remove(stagingMetaPath(staged))
	fi, statErr := sc.Stat(real)
	if statErr != nil || fi.Size() != size {
		return TransferOut{}, false, internalMsg(tagf(CodeUnverified,
			"upload published %s but the result does not check out (%v); inspect it before relying on it", real, statErr))
	}
	// Our own verified bytes are known content: record them so a redeploy is
	// not blocked by the read-before-write guard.
	markWritten(s, real, fi)
	if resumed > 0 {
		if note != "" {
			note += "; "
		}
		note += fmt.Sprintf("resumed from %d bytes staged by an earlier attempt", resumed)
	}
	return TransferOut{
		Bytes: written, LocalSize: size, RemoteSize: size,
		ResumedFrom: resumed,
		Verified:    true, Verify: verifyMode, Atomic: atomicPublish, Note: note,
	}, false, nil
}

func (srv *Server) sshDownload(ctx context.Context, req *mcp.CallToolRequest, p TransferParams) (*mcp.CallToolResult, TransferOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, TransferOut{}, err
	}
	mode, err := parseVerify(p.Verify)
	if err != nil {
		return nil, TransferOut{}, err
	}
	// Pre-stat: the size drives both the progress ceiling and the expected
	// byte count we verify against.
	fi, err := sftpGuarded(s, func(sc *sftp.Client) (os.FileInfo, error) {
		return sc.Stat(realPath(sc, p.RemotePath))
	})
	if err != nil {
		return nil, TransferOut{}, internalErr(fmt.Errorf("cannot stat %s: %w", p.RemotePath, err))
	}
	if fi.IsDir() {
		return nil, TransferOut{}, invalid(fmt.Sprintf("%s is a directory; download one file at a time", p.RemotePath))
	}
	size := fi.Size()
	out, err := sftpGuardedTransfer(s, size, "download", func(sc *sftp.Client, prog *sftpProgress) (TransferOut, error) {
		real := realPath(sc, p.RemotePath)
		remote, err := sc.Open(real)
		if err != nil {
			return TransferOut{}, internalErr(fmt.Errorf("cannot open %s: %w", real, err))
		}
		defer remote.Close()
		// Land in a sibling temp file, then rename: an interrupted download
		// must not leave a half file where a good one used to be.
		tmp := p.LocalPath + ".spm-part-" + randToken()
		local, err := os.Create(tmp)
		if err != nil {
			return TransferOut{}, invalid(fmt.Sprintf("cannot create local file %s: %v", p.LocalPath, err))
		}
		written, copyErr := io.CopyBuffer(&progressWriter{w: local, p: prog}, remote, make([]byte, 128*1024))
		if closeErr := local.Close(); copyErr == nil {
			copyErr = closeErr
		}
		if copyErr != nil {
			_ = os.Remove(tmp)
			return TransferOut{}, internalErr(fmt.Errorf("download of %s failed after %d of %d bytes: %w (the local file is untouched; the partial copy was discarded)", real, written, size, copyErr))
		}
		if written != size {
			_ = os.Remove(tmp)
			return TransferOut{}, internalMsg(tagf(CodeShortWrite,
				"download of %s stopped at %d of %d bytes (the server reports %d) — the local file is untouched, retry", real, written, size, size))
		}
		// Hash the remote side first, then the local temp: the destination
		// file is only replaced once the bytes in hand are proven.
		verifyMode, note := verifySize, ""
		if mode == verifySHA256 {
			if sum, tool, hashErr := remoteSHA256(s, real); hashErr != nil {
				note = "size verified; sha256 unavailable (" + hashErr.Error() + ")"
			} else if localSum, lerr := sha256Local(tmp); lerr != nil {
				note = "size verified; cannot hash the local copy (" + lerr.Error() + ")"
			} else if localSum != sum {
				_ = os.Remove(tmp)
				return TransferOut{}, internalMsg(tagf(CodeUnverified,
					"download of %s did not land: remote %s, local %s (%s) — the file changed while it was being read, or the link corrupted it; the local file is untouched",
					real, sum, localSum, tool))
			} else {
				verifyMode = verifySHA256
			}
		}
		if err := os.Rename(tmp, p.LocalPath); err != nil {
			_ = os.Remove(tmp)
			return TransferOut{}, invalid(fmt.Sprintf("download received %d verified bytes but cannot replace %s: %v", written, p.LocalPath, err))
		}
		srv.audit.Log(s.ID, "ssh_download", map[string]any{
			"remote_path": real, "local_path": p.LocalPath, "bytes": written,
			"verified": true, "verify": verifyMode,
		})
		return TransferOut{
			Bytes: written, LocalSize: written, RemoteSize: size,
			Verified: true, Verify: verifyMode, Atomic: true, Note: note,
		}, nil
	})
	if err != nil {
		return nil, TransferOut{}, err
	}
	return nil, out, nil
}

func (srv *Server) sshCopy(ctx context.Context, req *mcp.CallToolRequest, p SshCopyParams) (*mcp.CallToolResult, TransferOut, error) {
	from, err := srv.liveSession(p.FromSession)
	if err != nil {
		return nil, TransferOut{}, err
	}
	to, err := srv.liveSession(p.ToSession)
	if err != nil {
		return nil, TransferOut{}, err
	}
	if err := checkMutation(to, "ssh_copy"); err != nil {
		return nil, TransferOut{}, err
	}
	mode, err := parseVerify(p.Verify)
	if err != nil {
		return nil, TransferOut{}, err
	}
	// Pre-stat the source: its size drives the ceiling and the post-copy
	// byte-count check.
	srcInfo, err := sftpGuarded(from, func(sc *sftp.Client) (os.FileInfo, error) {
		return sc.Stat(realPath(sc, p.FromPath))
	})
	if err != nil {
		return nil, TransferOut{}, internalErr(fmt.Errorf("cannot stat %s: %w", p.FromPath, err))
	}
	if srcInfo.IsDir() {
		return nil, TransferOut{}, invalid(fmt.Sprintf("%s is a directory; copy one file at a time (use ssh_shell('cp -r') for trees)", p.FromPath))
	}
	srcSize := srcInfo.Size()
	if from.ID == to.ID {
		out, err := sftpGuardedSize(from, srcSize, "copy", func(sc *sftp.Client) (TransferOut, error) {
			realFrom := realPath(sc, p.FromPath)
			realTo := realPath(sc, p.ToPath)
			if realFrom == realTo {
				return TransferOut{}, invalid(fmt.Sprintf("%s and %s are the same file; refusing to copy", realFrom, realTo))
			}
			// Hardlinks share an inode across different paths.
			if a, b := devInode(from, realFrom), devInode(from, realTo); a != "" && a == b {
				return TransferOut{}, invalid(fmt.Sprintf("%s and %s are the same file (hardlink); refusing to copy", realFrom, realTo))
			}
			pathLock := to.WriteLockFor(realTo)
			pathLock.Lock()
			defer pathLock.Unlock()
			if fi, err := sc.Stat(realTo); err == nil {
				if fi.IsDir() {
					return TransferOut{}, invalid(fmt.Sprintf("%s is a directory; specify a full file path", realTo))
				}
				fp := Fingerprint{Size: uint64(fi.Size()), Mtime: uint32(fi.ModTime().Unix())}
				if fp.Size > 0 {
					if err := guardCheck(to, realTo, fp, "ssh_copy"); err != nil {
						return TransferOut{}, err
					}
				}
			}
			src, err := sc.Open(realFrom)
			if err != nil {
				return TransferOut{}, internalErr(err)
			}
			defer src.Close()
			tmp := tempSibling(realTo)
			dst, err := sc.Create(tmp)
			if err != nil {
				return TransferOut{}, createError(err, realTo)
			}
			written, copyErr := dst.ReadFrom(src)
			if closeErr := dst.Close(); copyErr == nil {
				copyErr = closeErr
			}
			if copyErr != nil {
				_ = sc.Remove(tmp)
				return TransferOut{}, internalErr(fmt.Errorf("copy %s -> %s failed after %d of %d bytes: %w (nothing was published; the destination file is untouched)", realFrom, realTo, written, srcSize, copyErr))
			}
			if written != srcSize {
				_ = sc.Remove(tmp)
				return TransferOut{}, internalMsg(tagf(CodeShortWrite,
					"copy %s -> %s wrote %d of %d bytes; nothing was published and the destination file is untouched: retry", realFrom, realTo, written, srcSize))
			}
			verifyMode, note, verr := copyVerify(from, to, sc, realFrom, tmp, srcSize, mode)
			if verr != nil {
				_ = sc.Remove(tmp)
				return TransferOut{}, internalMsg(tagf(CodeUnverified,
					"copy did not publish %s: %v (the destination file is untouched; the staged copy was discarded)", realTo, verr))
			}
			atomicPublish, pubErr := publishTemp(sc, tmp, realTo)
			if pubErr != nil {
				_ = sc.Remove(tmp)
				return TransferOut{}, internalErr(fmt.Errorf("copy wrote %d bytes but could not publish them to %s: %w (the destination file is untouched)", written, realTo, pubErr))
			}
			fiTo, statErr := sc.Stat(realTo)
			if statErr != nil || fiTo.Size() != srcSize {
				return TransferOut{}, internalMsg(tagf(CodeUnverified, "copy published %s but the result does not check out (%v)", realTo, statErr))
			}
			markWritten(to, realTo, fiTo)
			srv.audit.Log(from.ID, "ssh_copy", map[string]any{"from": realFrom, "to": realTo, "bytes": written, "verify": verifyMode, "atomic": atomicPublish})
			return TransferOut{Bytes: written, LocalSize: srcSize, RemoteSize: srcSize, Verified: true, Verify: verifyMode, Atomic: atomicPublish, Note: note}, nil
		})
		if err != nil {
			return nil, TransferOut{}, err
		}
		return nil, out, nil
	}

	// Different sessions: two independent SFTP clients, no shared locks.
	out, err := sftpGuardedSize(from, srcSize, "copy", func(scFrom *sftp.Client) (TransferOut, error) {
		scTo, err := to.SFTP()
		if err != nil {
			return TransferOut{}, internalErr(err)
		}
		realFrom := realPath(scFrom, p.FromPath)
		realTo := realPath(scTo, p.ToPath)
		if from.Target == to.Target && realFrom == realTo {
			return TransferOut{}, invalid(fmt.Sprintf("%s and %s are the same file; refusing to copy", realFrom, realTo))
		}
		if from.Target == to.Target {
			if a, b := devInode(from, realFrom), devInode(to, realTo); a != "" && a == b {
				return TransferOut{}, invalid(fmt.Sprintf("%s and %s are the same file (hardlink); refusing to copy", realFrom, realTo))
			}
		}
		pathLock := to.WriteLockFor(realTo)
		pathLock.Lock()
		defer pathLock.Unlock()
		if fi, err := scTo.Stat(realTo); err == nil {
			if fi.IsDir() {
				return TransferOut{}, invalid(fmt.Sprintf("%s is a directory; specify a full file path", realTo))
			}
			fp := Fingerprint{Size: uint64(fi.Size()), Mtime: uint32(fi.ModTime().Unix())}
			if fp.Size > 0 {
				if err := guardCheck(to, realTo, fp, "ssh_copy"); err != nil {
					return TransferOut{}, err
				}
			}
		}
		src, err := scFrom.Open(realFrom)
		if err != nil {
			return TransferOut{}, internalErr(err)
		}
		defer src.Close()
		tmp := tempSibling(realTo)
		dst, err := scTo.Create(tmp)
		if err != nil {
			return TransferOut{}, createError(err, realTo)
		}
		written, copyErr := dst.ReadFrom(src)
		if closeErr := dst.Close(); copyErr == nil {
			copyErr = closeErr
		}
		if copyErr != nil {
			_ = scTo.Remove(tmp)
			return TransferOut{}, internalErr(fmt.Errorf("copy %s -> %s(%s) failed after %d of %d bytes: %w (nothing was published; the destination file is untouched)", realFrom, to.ID, realTo, written, srcSize, copyErr))
		}
		if written != srcSize {
			_ = scTo.Remove(tmp)
			return TransferOut{}, internalMsg(tagf(CodeShortWrite,
				"copy %s -> %s(%s) wrote %d of %d bytes; nothing was published and the destination file is untouched: retry", realFrom, to.ID, realTo, written, srcSize))
		}
		verifyMode, note, verr := copyVerify(from, to, scTo, realFrom, tmp, srcSize, mode)
		if verr != nil {
			_ = scTo.Remove(tmp)
			return TransferOut{}, internalMsg(tagf(CodeUnverified,
				"copy did not publish %s: %v (the destination file is untouched; the staged copy was discarded)", realTo, verr))
		}
		atomicPublish, pubErr := publishTemp(scTo, tmp, realTo)
		if pubErr != nil {
			_ = scTo.Remove(tmp)
			return TransferOut{}, internalErr(fmt.Errorf("copy wrote %d bytes but could not publish them to %s: %w (the destination file is untouched)", written, realTo, pubErr))
		}
		fiTo, statErr := scTo.Stat(realTo)
		if statErr != nil || fiTo.Size() != srcSize {
			return TransferOut{}, internalMsg(tagf(CodeUnverified, "copy published %s but the result does not check out (%v)", realTo, statErr))
		}
		markWritten(to, realTo, fiTo)
		srv.audit.Log(from.ID, "ssh_copy", map[string]any{"from": realFrom, "to_session": to.ID, "to": realTo, "bytes": written, "verify": verifyMode, "atomic": atomicPublish})
		return TransferOut{Bytes: written, LocalSize: srcSize, RemoteSize: srcSize, Verified: true, Verify: verifyMode, Atomic: atomicPublish, Note: note}, nil
	})
	if err != nil {
		return nil, TransferOut{}, err
	}
	return nil, out, nil
}

// ── port forwards ───────────────────────────────────────────────────────────

func (srv *Server) sshForwardOpen(ctx context.Context, req *mcp.CallToolRequest, p SshForwardOpenParams) (*mcp.CallToolResult, SshForwardOpenOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, SshForwardOpenOut{}, err
	}
	listenPort := 0
	if p.ListenPort != nil {
		listenPort = *p.ListenPort
	}
	var target string
	switch p.Kind {
	case "local", "remote":
		if p.TargetHost == "" || p.TargetPort == nil {
			return nil, SshForwardOpenOut{}, invalid(fmt.Sprintf("kind=%s requires target_host and target_port", p.Kind))
		}
		target = net.JoinHostPort(p.TargetHost, strconv.Itoa(*p.TargetPort))
	case "dynamic":
		// SOCKS5 carries the per-connection target.
	default:
		return nil, SshForwardOpenOut{}, invalid(fmt.Sprintf("kind must be local|remote|dynamic, got '%s'", p.Kind))
	}
	if p.ListenHost == "" {
		p.ListenHost = "127.0.0.1"
	}
	f, err := srv.openForward(s, p.Kind, p.ListenHost, listenPort, target)
	if err != nil {
		return nil, SshForwardOpenOut{}, internalErr(err)
	}
	host, portStr, err := net.SplitHostPort(f.listen.Addr().String())
	if err != nil {
		host, portStr = p.ListenHost, strconv.Itoa(listenPort)
	}
	boundPort, _ := strconv.Atoi(portStr)
	srv.audit.Log(s.ID, "ssh_forward_open", map[string]any{"kind": p.Kind, "listen": net.JoinHostPort(host, portStr), "target": target})
	return nil, SshForwardOpenOut{ForwardID: f.id, ListenHost: host, ListenPort: boundPort}, nil
}

func (srv *Server) sshForwardClose(ctx context.Context, req *mcp.CallToolRequest, p SshForwardCloseParams) (*mcp.CallToolResult, SshForwardCloseOut, error) {
	if !srv.closeForwardByID(p.ForwardID) {
		return nil, SshForwardCloseOut{}, invalid(fmt.Sprintf("unknown forward '%s'", p.ForwardID))
	}
	srv.audit.Log("config", "ssh_forward_close", map[string]any{"forward_id": p.ForwardID})
	return nil, SshForwardCloseOut{Closed: true}, nil
}

func (srv *Server) sshForwardList(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, SshForwardListOut, error) {
	srv.forwardsMu.Lock()
	out := make([]ForwardSummary, 0, len(srv.forwards))
	for _, f := range srv.forwards {
		host, portStr, err := net.SplitHostPort(f.listen.Addr().String())
		if err != nil {
			host, portStr = "", "0"
		}
		port, _ := strconv.Atoi(portStr)
		out = append(out, ForwardSummary{
			ForwardID:  f.id,
			SessionID:  f.sessionID,
			Kind:       f.kind,
			ListenHost: host,
			ListenPort: port,
			Target:     f.target,
		})
	}
	srv.forwardsMu.Unlock()
	return nil, SshForwardListOut{Forwards: out}, nil
}

// ── stream paging ───────────────────────────────────────────────────────────

func (srv *Server) sshReadStream(ctx context.Context, req *mcp.CallToolRequest, p SshReadStreamParams) (*mcp.CallToolResult, SshReadStreamOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, SshReadStreamOut{}, err
	}
	if p.FromOffset != nil && *p.FromOffset < 0 {
		return nil, SshReadStreamOut{}, invalid("from_offset must be >= 0")
	}
	if p.FromLine != nil && *p.FromLine < 0 {
		return nil, SshReadStreamOut{}, invalid("from_line must be >= 0")
	}
	maxBytes := int64Or(&p.MaxBytes, 65536)
	lineMode := p.FromLine != nil || p.MaxLines > 0

	if !lineMode {
		from := s.Shared.BaseOffset()
		if p.FromOffset != nil {
			from = *p.FromOffset
		}
		b, end, trunc := s.Shared.ReadStream(from)
		if int64(len(b)) > maxBytes {
			b = b[:maxBytes]
		}
		out := SshReadStreamOut{
			Content:    string(b),
			NextOffset: from + int64(len(b)),
			Mode:       "bytes",
			EOF:        from+int64(len(b)) >= end,
		}
		if trunc != nil {
			out.TruncatedFrom = trunc
		}
		return nil, out, nil
	}

	// Line mode: whole lines only, so a cursor is never mid-line.
	maxLines := int64Or(&p.MaxLines, 200)
	base := s.Shared.BaseOffset()
	startOff := base
	if p.FromOffset != nil && *p.FromOffset > base {
		startOff = *p.FromOffset
	}
	b, end, trunc := s.Shared.ReadStream(startOff)
	startLine := int64(0)
	if p.FromLine != nil {
		// Advance to the requested line within the retained window.
		skip, idx := *p.FromLine, 0
		for skip > 0 {
			i := bytes.IndexByte(b[idx:], '\n')
			if i < 0 {
				idx = len(b)
				break
			}
			idx += i + 1
			skip--
		}
		startOff += int64(idx)
		b = b[idx:]
		startLine = *p.FromLine - skip
	} else {
		// Snap a byte cursor forward to the next line start.
		if startOff > base && len(b) > 0 {
			if prev, _, _ := s.Shared.ReadStream(startOff - 1); len(prev) > 0 && prev[0] != '\n' {
				i := bytes.IndexByte(b, '\n')
				if i < 0 {
					startOff, b = end, nil
				} else {
					startOff += int64(i + 1)
					b = b[i+1:]
				}
			}
		}
		startLine = countLines(s.Shared, base, startOff)
	}

	// Collect whole lines, then (at EOF) the unterminated tail.
	var cut int64
	var consumed int64
	partial := false
	for consumed < maxLines {
		i := bytes.IndexByte(b[cut:], '\n')
		if i < 0 {
			if cut < int64(len(b)) {
				// An unterminated tail: at EOF it is the last line; on a live
				// shell it is whatever is buffered so far (usually a prompt).
				// Return it rather than stalling the cursor forever, and say
				// so, because more bytes may still extend it.
				cut = int64(len(b))
				consumed++
				partial = true
			}
			break
		}
		cut += int64(i) + 1
		consumed++
		if cut > maxBytes {
			break
		}
	}
	// Line mode is for reading real output: drop the scaffolding this tool
	// writes into the PTY (echo toggle, end marker, shell probe), the same
	// lines the screen model already hides. Offsets still advance over them,
	// so cursors stay exact.
	chunk, returned := filterScaffoldLines(string(b[:cut]), defaultTrue(p.StripANSI))
	out := SshReadStreamOut{
		Content:    chunk,
		NextOffset: startOff + cut,
		Mode:       "lines",
		NextLine:   startLine + consumed,
		Lines:      returned,
		Partial:    partial,
		EOF:        startOff+cut >= end,
	}
	if trunc != nil {
		out.TruncatedFrom = trunc
	}
	return nil, out, nil
}

// filterScaffoldLines drops the PTY scaffolding lines from a chunk of whole
// lines and optionally strips ANSI sequences. It returns the text and how many
// lines survived.
func filterScaffoldLines(chunk string, strip bool) (string, int64) {
	if chunk == "" {
		return "", 0
	}
	var b strings.Builder
	b.Grow(len(chunk))
	var kept int64
	for _, ln := range strings.SplitAfter(chunk, "\n") {
		if ln == "" {
			continue
		}
		body := strings.TrimRight(ln, "\r\n")
		if isScaffoldLine(body) {
			continue
		}
		if strip {
			ln = stripANSI(ln)
		}
		b.WriteString(ln)
		kept++
	}
	return b.String(), kept
}

// countLines counts newlines in [from, to) of the retained window.
func countLines(s *Shared, from, to int64) int64 {
	if to <= from {
		return 0
	}
	b, _, _ := s.ReadStream(from)
	if int64(len(b)) > to-from {
		b = b[:to-from]
	}
	var n int64
	for _, c := range b {
		if c == '\n' {
			n++
		}
	}
	return n
}

// ── known_hosts ─────────────────────────────────────────────────────────────

func (srv *Server) sshResize(ctx context.Context, req *mcp.CallToolRequest, p SshResizeParams) (*mcp.CallToolResult, SshResizeOut, error) {
	s, err := srv.liveSession(p.SessionID)
	if err != nil {
		return nil, SshResizeOut{}, err
	}
	if p.Cols < 1 || p.Cols > 1000 || p.Rows < 1 || p.Rows > 1000 {
		return nil, SshResizeOut{}, invalid(fmt.Sprintf("cols and rows must be between 1 and 1000, got %dx%d", p.Cols, p.Rows))
	}
	if err := s.Channel.WindowChange(p.Rows, p.Cols); err != nil {
		return nil, SshResizeOut{}, internalErr(err)
	}
	s.Shared.Resize(p.Rows, p.Cols)
	srv.audit.Log(s.ID, "ssh_resize", map[string]any{"cols": p.Cols, "rows": p.Rows})
	return nil, SshResizeOut{Resized: true}, nil
}

func (srv *Server) sshKnownHosts(ctx context.Context, req *mcp.CallToolRequest, p SshKnownHostsParams) (*mcp.CallToolResult, SshKnownHostsOut, error) {
	switch p.Action {
	case "list":
		entries, err := ListKnownHosts()
		if err != nil {
			return nil, SshKnownHostsOut{}, internalErr(err)
		}
		if entries == nil {
			entries = []KnownHostsEntry{}
		}
		return nil, SshKnownHostsOut{Entries: entries}, nil
	case "remove":
		if p.Host == "" {
			return nil, SshKnownHostsOut{}, invalid("host is required for action=remove")
		}
		port := 22
		if p.Port != nil {
			port = *p.Port
		}
		n, err := RemoveKnownHost(p.Host, port)
		if err != nil {
			return nil, SshKnownHostsOut{}, internalErr(err)
		}
		srv.audit.Log("config", "ssh_known_hosts", map[string]any{"action": "remove", "host": p.Host, "port": port, "removed": n})
		return nil, SshKnownHostsOut{Removed: n}, nil
	default:
		return nil, SshKnownHostsOut{}, invalid(fmt.Sprintf("action must be \"list\" or \"remove\", got '%s'", p.Action))
	}
}

// ── registration ────────────────────────────────────────────────────────────

// addTool registers a typed handler without the SDK's strict input
// validation: the Rust build (schemars defaults) accepted unknown argument
// fields, and rejecting them would be a contract change. Missing required
// fields surface as handler-level invalid-params errors instead.
func addTool[In, Out any](s *mcp.Server, t *mcp.Tool, h func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error)) {
	tt := *t
	if tt.InputSchema == nil {
		schema, err := jsonschema.ForType(reflect.TypeFor[In](), &jsonschema.ForOptions{})
		if err != nil {
			panic(fmt.Sprintf("AddTool: tool %q: input schema: %v", t.Name, err))
		}
		tt.InputSchema = schema
	}
	s.AddTool(&tt, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var in In
		if req.Params.Arguments != nil {
			if err := json.Unmarshal(req.Params.Arguments, &in); err != nil {
				var errRes mcp.CallToolResult
				errRes.SetError(fmt.Errorf("validating \"arguments\": %v", err))
				return &errRes, nil
			}
		}
		res, out, err := h(ctx, req, in)
		if err != nil {
			var wireErr *jsonrpc.Error
			if errors.As(err, &wireErr) {
				return nil, wireErr
			}
			var errRes mcp.CallToolResult
			errRes.SetError(err)
			return &errRes, nil
		}
		if res == nil {
			res = &mcp.CallToolResult{}
		}
		outBytes, err := json.Marshal(out)
		if err != nil {
			return nil, fmt.Errorf("marshaling output: %w", err)
		}
		res.StructuredContent = json.RawMessage(outBytes)
		if res.Content == nil {
			res.Content = []mcp.Content{&mcp.TextContent{Text: string(outBytes)}}
		}
		return res, nil
	})
}

// RegisterTools wires all tools into the MCP server.
func RegisterTools(s *mcp.Server, srv *Server) {
	addTool(s, &mcp.Tool{
		Name:        "ssh_open",
		Description: "Open a persistent SSH shell session (PTY). Auth order: explicit private_key, then SSH agent, then password. Returns session_id used by all other tools. The shell persists: cwd, env, and aliases survive across ssh_shell calls. Refuses when a live session to the same user@host:port already exists (names the existing one; pass force=true for a second independent shell). Transport faults are retried automatically and every attempt is reported; on a transport-class failure the error carries a layer-by-layer probe ladder with a verdict.",
	}, srv.sshOpen)
	addTool(s, &mcp.Tool{
		Name:        "ssh_diagnose",
		Description: "Diagnose connectivity layer by layer: dns -> tcp (N attempts, measures loss) -> SSH banner -> key exchange -> host key -> auth -> shell, each timed, ending in a verdict that names the broken layer and who to blame. With session_id it diagnoses an OPEN session instead (keepalive round trip, channel setup, SFTP subsystem) and answers \"is the session dead or is the network dead?\". Use this instead of hand-writing TCP/banner probes: it returns per-layer latency, connect loss, and the SSH version string in one call.",
	}, srv.sshDiagnose)
	addTool(s, &mcp.Tool{
		Name:        "ssh_close",
		Description: "Close a session: terminates the shell channel and drops SFTP. Idempotent only for known ids.",
	}, srv.sshClose)
	addTool(s, &mcp.Tool{
		Name:        "ssh_reconnect",
		Description: "Re-establish a DEAD session using the credentials it was opened with (no need to re-supply a password or key). Keeps the same session_id and name. Only works on a session that is already dead — a healthy session is refused, because reconnecting would throw away a working shell. The remote shell state does not survive: cwd, environment, background jobs and port forwards from the old shell are gone.",
	}, srv.sshReconnect)
	addTool(s, &mcp.Tool{
		Name:        "ssh_list_servers",
		Description: "List configured servers from ~/.ssh-pty-mcp/servers.toml and Host aliases from ~/.ssh/config (passwords never shown). Open one with ssh_open(server=\"name\").",
	}, srv.sshListServers)
	addTool(s, &mcp.Tool{
		Name:        "ssh_add_server",
		Description: "Add or replace a server in ~/.ssh-pty-mcp/servers.toml (the file ssh_open(server=...) reads). Other entries are preserved; existing content keeps its encoding but is normalized to UTF-8 on write. Use this instead of hand-editing config: it validates the name and mode and keeps the file parseable. overwrite is optional — omit it when adding a new entry; pass overwrite=true only to replace an existing one. passwords are stored in plaintext (chmod 600 on Unix).",
	}, srv.sshAddServer)
	addTool(s, &mcp.Tool{
		Name:        "ssh_list",
		Description: "List all open sessions with their targets, shell kind, and liveness.",
	}, srv.sshList)
	addTool(s, &mcp.Tool{
		Name:        "ssh_shell",
		Description: "Run a command in the persistent shell and return clean output + exit code. Persistent shell: cwd/env/aliases survive across calls; `exit`/`logout` KILLS the whole session (open a new one). For system monitoring prefer batch commands (top -b -n 1, ps aux --sort=-%cpu | head) over interactive TUIs. PRECONDITION: the shell must be at a prompt — if you used ssh_type/ssh_press to start a long-running or interactive command (vi, passwd, ssh...), first confirm it finished via ssh_expect/ssh_screen, or use ssh_exec instead (stateless, never queues behind the shell). On timeout the command is NOT killed: the call returns partial output plus a task_id, the shell stays locked, and the rest of the output keeps being tracked — poll ssh_task_status(task_id) rather than retrying. If the shell is held by another command you get E_SHELL_BUSY immediately instead of a hang.",
	}, srv.sshShell)
	addTool(s, &mcp.Tool{
		Name:        "ssh_type",
		Description: "Type text verbatim into the terminal (no implicit newline — include \\n to submit). Returns the seq anchor for ssh_screen(since_seq). Content is redacted in the audit log. If the text starts a long-running or interactive command, confirm it finished (ssh_expect/ssh_screen) before calling ssh_shell.",
	}, srv.sshType)
	addTool(s, &mcp.Tool{
		Name:        "ssh_press",
		Description: "Virtual keyboard for TUI programs (top/htop/less/menus). Press a named key: \"q\", \"enter\", \"ctrl+c\", \"ctrl+x\", \"shift+tab\", \"up\", \"f5\"... Pair with ssh_screen: press -> ssh_screen(wait='quiet', since_seq=<returned seq>) -> decide.",
	}, srv.sshPress)
	addTool(s, &mcp.Tool{
		Name:        "ssh_signal",
		Description: "Send a signal (sigint/sigquit/sigterm/sigkill/sighup/sigtstp) via the SSH protocol to the shell's foreground process group. Note: some servers/sudo contexts ignore SSH signal requests — fallback is ssh_press(\"ctrl+c\") or ssh_shell(\"kill -<SIG> <pid>\").",
	}, srv.sshSignal)
	addTool(s, &mcp.Tool{
		Name:        "ssh_expect",
		Description: "Wait for a regex on the session. Use for prompts (password:, [y/n], menus). More precise than ssh_screen when you know what to wait for. mode=stream matches output arriving after this call; mode=screen matches the rendered screen. On timeout returns matched=false with whatever accumulated.",
	}, srv.sshExpect)
	addTool(s, &mcp.Tool{
		Name:        "ssh_screen",
		Description: "Returns the current rendered screen from the server-side terminal model — no SSH round-trip. The screen legitimately contains prior output (a real terminal keeps it until cleared): detect WHAT CHANGED with since_seq + wait, never by diffing screen text yourself. Typical loop: press/type -> ssh_screen(wait='quiet', since_seq=<returned seq>) -> decide. wait='change' returns on the first new byte; wait='none' snapshots immediately. On timeout returns the current screen with timed_out=true.",
	}, srv.sshScreen)
	addTool(s, &mcp.Tool{
		Name:        "file_read",
		Description: "Read a remote text file via SFTP (offset/limit for large files). Prefer this over opening vim/nano in the terminal. Binary files are rejected — use ssh_download for those.",
	}, srv.fileRead)
	addTool(s, &mcp.Tool{
		Name:        "file_write",
		Description: "Write a remote text file via SFTP (UTF-8 text only — for binary content, stage it locally and use ssh_upload). Prefer this over opening vim/nano in the terminal. mode=overwrite requires having read the full current file via file_read first — the server enforces this; partial reads are rejected with the missing byte ranges. overwrite on a NOT-YET-EXISTING file is allowed without any read. mode=append is always allowed and creates the file if missing. Parent directory must exist.",
	}, srv.fileWrite)
	addTool(s, &mcp.Tool{
		Name:        "ssh_upload",
		Description: "Upload a local file to the remote host via SFTP (binary-safe). Resumable: bytes the server acknowledged are staged at a deterministic side path (.<name>.spm-part) with a marker naming their source, so a dropped connection does not throw away the transfer — the same call retries (up to 3 attempts, each resuming from the acknowledged prefix with a narrower pipeline), and if every attempt fails the bytes stay staged for a later retry of the same file. Nothing is ever published unless the staged copy verifies against the source; the data is renamed into place, so a failed, stalled or truncated transfer never damages the file it was replacing. The result states bytes/resumed_from/attempts/verified/verify/atomic. Bounded by progress, not by file size: no data for 20s means stalled, and a slow link gets a size-derived ceiling instead of a fixed hour. Overwriting an existing remote file requires a prior full file_read of it (read-before-write guard), but rewriting a file this server just wrote does not.",
	}, srv.sshUpload)
	addTool(s, &mcp.Tool{
		Name:        "ssh_download",
		Description: "Download a remote file to the local machine via SFTP (binary-safe, no size limit, no guard). Lands in a temp sibling and is renamed into place, so an interrupted download never leaves a half file where a good one was. Reports verified/verify/atomic.",
	}, srv.sshDownload)
	addTool(s, &mcp.Tool{
		Name:        "ssh_exec",
		Description: "Execute a command via a one-shot SSH exec channel: stateless (no cwd/env carryover), protocol-level exit status, separate stdout/stderr, and completely isolated from the persistent shell (safe even while it runs an interactive program). Prefer this for simple read-only probes; use ssh_shell when you need shell state or features. On timeout the local channel closes but the REMOTE process may keep running (OpenSSH does not deliver signals to pty-less execs) — clean up with ssh_exec(\"pkill -f '<cmd>'\") or ssh_shell('kill -<SIG> <pid>').",
	}, srv.sshExec)
	addTool(s, &mcp.Tool{
		Name:        "ssh_ready",
		Description: "Probe whether the shell is at a prompt (ready to accept commands). Writes one harmless probe line; if the shell or a foreground program does not answer within probe_timeout_ms, returns ready=false. Use before ssh_type-driven interactive sequences.",
	}, srv.sshReady)
	addTool(s, &mcp.Tool{
		Name:        "ssh_shell_async",
		Description: "Start a command in the persistent shell without blocking; returns task_id. Same semantics as ssh_shell (state persists, at-prompt precondition; `exit` in the command KILLS the whole session, not just the task). It QUEUES, it does not block other tools: only one command runs in the shell at a time and the task holds the shell until it finishes, while ssh_exec / ssh_screen / ssh_expect / file and transfer tools stay usable. You rarely need this explicitly — ssh_shell promotes itself to a task when it times out. Poll with ssh_task_status(wait_ms), list everything with ssh_task_list, interrupt with ssh_task_cancel.",
	}, srv.sshShellAsync)
	addTool(s, &mcp.Tool{
		Name:        "ssh_task_status",
		Description: "Check a background task (from ssh_shell_async, or a command ssh_shell promoted on timeout). With wait_ms > 0 it blocks until the task finishes or the wait elapses: prefer one call with wait_ms over polling in a loop. Returns status running/done/error plus output, exit_code and elapsed time.",
	}, srv.sshTaskStatus)
	addTool(s, &mcp.Tool{
		Name:        "ssh_task_list",
		Description: "List background tasks for this server (optionally one session): task_id, session, running/done/error, elapsed, exit code. Use it when you lost a task_id or want to know what still holds a shell. Finished tasks are dropped after 15 minutes.",
	}, srv.sshTaskList)
	addTool(s, &mcp.Tool{
		Name:        "ssh_task_cancel",
		Description: "Cancel a running ssh_shell_async task: sends SIGINT (ctrl+c) to the remote foreground command and stops the local wait. The session stays alive and usable. A command ignoring SIGINT keeps running remotely — follow up with ssh_shell('kill -<SIG> <pid>') if needed.",
	}, srv.sshTaskCancel)
	addTool(s, &mcp.Tool{
		Name:        "ssh_copy",
		Description: "Copy a file directly between two SSH sessions (possibly different hosts), streamed through this server — no local disk staging. The destination is written to a temp sibling and renamed into place (a failed copy never damages the existing file) and verified by size (sha256 when both sides have a hashing tool). Overwriting an existing destination requires a prior full file_read of it on the destination session (read-before-write guard). Same-host copies are simpler via ssh_shell('cp -r a b').",
	}, srv.sshCopy)
	addTool(s, &mcp.Tool{
		Name:        "file_edit",
		Description: "Surgical text replacement in a remote file (like a local Edit tool): finds old_string exactly and replaces it. Requires the matched region to be covered by a prior file_read (read-before-write guard); replace_all additionally requires full-file coverage. Fails when old_string is absent or matches multiple times (unless replace_all). UTF-8 text only, 16 MiB cap.",
	}, srv.fileEdit)
	addTool(s, &mcp.Tool{
		Name:        "file_mkdir",
		Description: "Create a remote directory (blocked in readonly sessions). parents=true creates the full path like mkdir -p; the default fails when the parent does not exist. Idempotent: an existing directory returns made=false.",
	}, srv.fileMkdir)
	addTool(s, &mcp.Tool{
		Name:        "file_list",
		Description: "List a remote directory via SFTP (names, sizes, mtimes, modes, sorted). Read-only — works in readonly sessions.",
	}, srv.fileList)
	addTool(s, &mcp.Tool{
		Name:        "file_stat",
		Description: "Stat a remote path via SFTP (size, mtime, is_dir, mode). Read-only — works in readonly sessions.",
	}, srv.fileStat)
	addTool(s, &mcp.Tool{
		Name:        "ssh_known_hosts",
		Description: "Manage the local ~/.ssh/known_hosts file. action=list returns every learned host key with its SHA256 fingerprint. action=remove deletes the entries for host[:port] — the recovery path when accept-new refuses a changed key (rebuilt host, reused IP). Hashed entries (|1|...) cannot be matched by host.",
	}, srv.sshKnownHosts)
	addTool(s, &mcp.Tool{
		Name:        "ssh_resize",
		Description: "Resize the session's PTY (cols x rows). Use before starting wide TUI programs (htop, vim splits) so their full layout renders on the screen model.",
	}, srv.sshResize)
	addTool(s, &mcp.Tool{
		Name:        "ssh_forward_open",
		Description: "Open a port forward over an SSH session. kind=local (-L): listen on this machine, the target is reached FROM the SSH server (reach databases behind the host). kind=remote (-R): the SSH server listens, the target is reached from this machine. kind=dynamic (-D): local SOCKS5 proxy, per-connection target reached from the SSH server. listen_port=0 picks a free port (returned in the result). Forwards close when the session closes.",
	}, srv.sshForwardOpen)
	addTool(s, &mcp.Tool{
		Name:        "ssh_forward_close",
		Description: "Close a port forward opened by ssh_forward_open.",
	}, srv.sshForwardClose)
	addTool(s, &mcp.Tool{
		Name:        "ssh_forward_list",
		Description: "List active port forwards with their listen addresses and targets.",
	}, srv.sshForwardList)
	addTool(s, &mcp.Tool{
		Name:        "ssh_auth_answer",
		Description: "Complete a pending ssh_open that returned auth_id + prompts (interactive_auth=true with MFA/keyboard-interactive servers). Pass the answers in prompt order; the returned shape is the normal ssh_open result with session_id. Handshakes expire after 120s.",
	}, srv.sshAuthAnswer)
	addTool(s, &mcp.Tool{
		Name:        "ssh_read_stream",
		Description: "Page through the session's raw output stream. Byte mode: absolute offsets, raw bytes, exact (from_offset + next_offset) — the paging companion to ssh_shell, which returns only the output TAIL plus output_start_offset/stream_offset. Line mode (max_lines, or from_line): returns only WHOLE lines — never cuts a line in half, snaps a byte cursor forward to the next line start, strips ANSI per line, and returns next_line as the cursor; use it for journalctl/ps/ls-style output. The buffer keeps the last 1 MiB; truncated_from reports when older bytes are gone.",
	}, srv.sshReadStream)
}
