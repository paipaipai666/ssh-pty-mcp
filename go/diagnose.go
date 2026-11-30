// Layered connection diagnosis: one call walks dns -> tcp -> banner -> kex ->
// hostkey -> auth -> shell, times each layer, and ends with a verdict naming
// the layer that broke. A bare "connection failed" forces the caller to
// reproduce the ladder by hand; the ladder is the diagnosis.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// ProbeLayer is one rung of the ladder.
type ProbeLayer struct {
	Layer  string `json:"layer"`
	Status string `json:"status"` // ok | fail | slow | skip
	MS     int64  `json:"ms"`
	Detail string `json:"detail,omitempty"`
}

const (
	probeOK   = "ok"
	probeFail = "fail"
	probeSlow = "slow"
	probeSkip = "skip"
)

// probeConfig tunes the ladder.
type probeConfig struct {
	attempts  int           // TCP connect attempts (loss measurement)
	dialTO    time.Duration // per TCP attempt
	bannerTO  time.Duration
	handshake time.Duration
	shellTO   time.Duration
	skipAuth  bool
}

func defaultProbeConfig() probeConfig {
	return probeConfig{
		attempts:  3,
		dialTO:    3 * time.Second,
		bannerTO:  5 * time.Second,
		handshake: 12 * time.Second,
		shellTO:   6 * time.Second,
	}
}

// fastProbeConfig is the ladder budget for an automatic diagnosis on the
// failure path: bounded so a failed ssh_open stays a tool call, not an outage.
func fastProbeConfig() probeConfig {
	return probeConfig{
		attempts:  2,
		dialTO:    2 * time.Second,
		bannerTO:  3 * time.Second,
		handshake: 8 * time.Second,
		shellTO:   4 * time.Second,
	}
}

// probeLadder walks the connection layers and returns them plus a verdict.
func probeLadder(r resolved, params *ConnectParams, cfg probeConfig) ([]ProbeLayer, string, string) {
	var layers []ProbeLayer
	addr := net.JoinHostPort(r.host, strconv.Itoa(r.port))

	// ── dns ────────────────────────────────────────────────────────────────
	dnsStart := time.Now()
	if ip := net.ParseIP(r.host); ip != nil {
		layers = append(layers, ProbeLayer{"dns", probeOK, time.Since(dnsStart).Milliseconds(), "literal address " + r.host + " (no lookup)"})
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), cfg.dialTO)
		addrs, err := net.DefaultResolver.LookupHost(ctx, r.host)
		cancel()
		ms := time.Since(dnsStart).Milliseconds()
		if err != nil {
			layers = append(layers, ProbeLayer{"dns", probeFail, ms, err.Error()})
			return layers, CodeDNS, fmt.Sprintf("name resolution failed for %s — nothing else can be tested; check the hostname, /etc/hosts, or the resolver", r.host)
		}
		layers = append(layers, ProbeLayer{"dns", probeOK, ms, strings.Join(addrs, ", ")})
	}

	// ── tcp (N attempts: loss is the finding, not just failure) ────────────
	var latencies []time.Duration
	var lastErr error
	tcpStart := time.Now()
	for i := 0; i < cfg.attempts; i++ {
		s := time.Now()
		c, err := net.DialTimeout("tcp", addr, cfg.dialTO)
		if err != nil {
			lastErr = err
			continue
		}
		latencies = append(latencies, time.Since(s))
		c.Close()
	}
	tcpMS := time.Since(tcpStart).Milliseconds()
	if len(latencies) == 0 {
		code, _ := classifyConnError(lastErr)
		if code == "" {
			code = CodeDialTimeout
		}
		msg := "unreachable"
		if lastErr != nil {
			msg = lastErr.Error()
		}
		layers = append(layers, ProbeLayer{"tcp", probeFail, tcpMS, fmt.Sprintf("0/%d connected: %s", cfg.attempts, msg)})
		return layers, code, fmt.Sprintf("TCP to %s failed on all %d attempts — the port is closed, filtered, or the host is down. Nothing above this layer can be tested", addr, cfg.attempts)
	}
	loss := cfg.attempts - len(latencies)
	tcpDetail := fmt.Sprintf("%d/%d connected, %s–%s",
		len(latencies), cfg.attempts, roundMS(latencies[0]), roundMS(maxDur(latencies)))
	status := probeOK
	if loss > 0 {
		status = probeSlow
		tcpDetail += fmt.Sprintf(" (%d timed out — lossy path)", loss)
	}
	layers = append(layers, ProbeLayer{"tcp", status, tcpMS, tcpDetail})

	// ── banner (is an SSH server actually answering?) ──────────────────────
	bannerStart := time.Now()
	bannerText, bannerErr := readBanner(addr, cfg.dialTO, cfg.bannerTO)
	bannerMS := time.Since(bannerStart).Milliseconds()
	if bannerErr != nil {
		layers = append(layers, ProbeLayer{"banner", probeFail, bannerMS, bannerErr.Error()})
		return layers, CodeNotSSH, fmt.Sprintf("port %d is open but does not speak SSH: %v. A firewall/proxy is terminating the connection, or a different service owns that port", r.port, bannerErr)
	}
	layers = append(layers, ProbeLayer{"banner", probeOK, bannerMS, bannerText})

	// ── handshake + host key + auth (one connection, all methods) ──────────
	if cfg.skipAuth {
		layers = append(layers, ProbeLayer{"auth", probeSkip, 0, "skipped"})
		return layers, "", ""
	}
	hsLayer, keyLayer, authVerdict := probeHandshake(r, params, addr, cfg)
	if keyLayer != nil {
		layers = append(layers, *keyLayer)
	}
	layers = append(layers, hsLayer.layer)
	if authVerdict != "" {
		return layers, authVerdict, hsLayer.verdict
	}

	// ── shell (auth succeeded: can we get a PTY and a prompt?) ─────────────
	shellStart := time.Now()
	shellDetail, shellErr := probeShell(r, params, addr, cfg)
	shellMS := time.Since(shellStart).Milliseconds()
	if shellErr != nil {
		layers = append(layers, ProbeLayer{"shell", probeFail, shellMS, shellErr.Error()})
		return layers, CodeShell, fmt.Sprintf("authentication succeeded but no shell came up: %v. The account may be nologin/sftp-only, or MaxSessions is exhausted", shellErr)
	}
	layers = append(layers, ProbeLayer{"shell", probeOK, shellMS, shellDetail})

	if loss > 0 {
		return layers, CodePathLossy, fmt.Sprintf("every layer works but %d of %d TCP connects timed out — the path is lossy. Short commands stay usable; transfers will stall and long sessions will die. Fix the link (or raise retries) before blaming the tools", loss, cfg.attempts)
	}
	return layers, "", "all layers ok: transport, host key, auth and shell are healthy — a failure you are seeing elsewhere is command-, policy- or state-level, not connectivity"
}

type handshakeResult struct {
	layer   ProbeLayer
	verdict string
}

// probeHandshake runs one SSH handshake with every candidate auth method,
// reporting host key and auth as separate layers so a key change is never
// misreported as bad credentials.
func probeHandshake(r resolved, params *ConnectParams, addr string, cfg probeConfig) (handshakeResult, *ProbeLayer, string) {
	conn, err := net.DialTimeout("tcp", addr, cfg.dialTO)
	if err != nil {
		return handshakeResult{ProbeLayer{"handshake", probeFail, 0, err.Error()}, ""}, nil, CodeDialTimeout
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(cfg.handshake))

	checker, _ := knownhosts.New(knownHostsPath())
	var keyDetail, keyProblem, keyUnknown string
	hostKeyCB := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		keyDetail = key.Type() + " " + ssh.FingerprintSHA256(key)
		if checker == nil {
			return nil
		}
		if err := checker(hostname, remote, key); err != nil {
			var ke *knownhosts.KeyError
			if errors.As(err, &ke) && len(ke.Want) > 0 {
				keyProblem = "the server key does not match ~/.ssh/known_hosts"
			} else {
				// An unknown key on first contact is normal, not a failure.
				keyUnknown = "first contact: not in ~/.ssh/known_hosts yet (accept-new would learn it)"
			}
		}
		return nil // report, do not enforce: the ladder's job is diagnosis
	}

	methods := authMethods(r, params)
	clientCfg := &ssh.ClientConfig{
		User:            r.user,
		Auth:            methods,
		HostKeyCallback: hostKeyCB,
		Timeout:         cfg.handshake,
	}
	start := time.Now()
	sc, chans, reqs, hsErr := ssh.NewClientConn(conn, addr, clientCfg)
	ms := time.Since(start).Milliseconds()

	var keyLayer *ProbeLayer
	if keyDetail != "" {
		st, note := probeOK, keyUnknown
		if keyProblem != "" {
			st, note = probeFail, keyProblem
		}
		detail := keyDetail
		if note != "" {
			detail += " — " + note
		}
		keyLayer = &ProbeLayer{"hostkey", st, 0, detail}
	}

	if hsErr != nil {
		code, _ := classifyConnError(hsErr)
		if keyProblem != "" {
			return handshakeResult{ProbeLayer{"kex", probeOK, ms, "handshake reached key exchange"}, ""}, keyLayer,
				CodeHostkey
		}
		if code == CodeAuth {
			return handshakeResult{ProbeLayer{"auth", probeFail, ms, fmt.Sprintf("server rejected every method (%s): %v", methodNames(methods), hsErr)}, ""}, keyLayer, CodeAuth
		}
		return handshakeResult{ProbeLayer{"kex", probeFail, ms, hsErr.Error()}, ""}, keyLayer, CodeKex
	}
	client := ssh.NewClient(sc, chans, reqs)
	client.Close()
	return handshakeResult{ProbeLayer{"auth", probeOK, ms, "accepted " + methodNames(methods)}, ""}, keyLayer, ""
}

// probeShell opens a session channel and proves the shell answers.
func probeShell(r resolved, params *ConnectParams, addr string, cfg probeConfig) (string, error) {
	conn, err := net.DialTimeout("tcp", addr, cfg.dialTO)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(cfg.handshake + cfg.shellTO))
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User:            r.user,
		Auth:            authMethods(r, params),
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // already reported by the kex layer
		Timeout:         cfg.handshake,
	})
	if err != nil {
		return "", err
	}
	client := ssh.NewClient(sc, chans, reqs)
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("open session channel: %w", err)
	}
	defer sess.Close()
	if err := sess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
		return "", fmt.Errorf("request pty: %w", err)
	}
	out, err := sess.StdoutPipe()
	if err != nil {
		return "", err
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		return "", err
	}
	if err := sess.Shell(); err != nil {
		return "", fmt.Errorf("request shell: %w", err)
	}
	marker := "__SPM_DIAG_" + randToken() + "__"
	if _, err := stdin.Write([]byte("printf '%s\\n' " + marker + "\n")); err != nil {
		return "", err
	}
	if !waitReaderContains(out, []byte(marker), cfg.shellTO) {
		return "", fmt.Errorf("PTY opened but the shell printed nothing in %s (nologin? interactive rc blocking? MaxSessions?)", cfg.shellTO)
	}
	return "PTY + shell answered the probe", nil
}

// waitReaderContains drains r until needle appears or the timeout elapses.
func waitReaderContains(r interface{ Read([]byte) (int, error) }, needle []byte, d time.Duration) bool {
	type result struct{ ok bool }
	ch := make(chan result, 1)
	go func() {
		buf := make([]byte, 4096)
		var acc []byte
		for {
			n, err := r.Read(buf)
			if n > 0 {
				acc = append(acc, buf[:n]...)
				if strings.Contains(string(acc), string(needle)) {
					ch <- result{true}
					return
				}
				if len(acc) > 1<<20 {
					acc = acc[len(acc)-4096:]
				}
			}
			if err != nil {
				ch <- result{false}
				return
			}
		}
	}()
	select {
	case res := <-ch:
		return res.ok
	case <-time.After(d):
		return false
	}
}

// readBanner reads the SSH identification string (the cheapest possible
// "is an SSH server there at all" probe).
func readBanner(addr string, dialTO, readTO time.Duration) (string, error) {
	conn, err := net.DialTimeout("tcp", addr, dialTO)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(readTO))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("connected but no banner in %s: %w (port open, nothing speaking SSH)", readTO, err)
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "SSH-2.0") {
		snippet := line
		if len(snippet) > 60 {
			snippet = snippet[:60]
		}
		return "", fmt.Errorf("banner is not SSH: %q (HTTP proxy or a different service on this port)", snippet)
	}
	return line, nil
}

// formatLadder renders layers + verdict as the compact block appended to a
// failed ssh_open, so the caller sees the whole ladder without a second call.
func formatLadder(layers []ProbeLayer, code, verdict string) string {
	var b strings.Builder
	b.WriteString("probe ladder:")
	for _, l := range layers {
		fmt.Fprintf(&b, "\n  %-9s %-4s %5dms  %s", l.Layer, l.Status, l.MS, l.Detail)
	}
	if verdict != "" {
		b.WriteString("\n  verdict: ")
		if code != "" {
			b.WriteString("[" + code + "] ")
		}
		b.WriteString(verdict)
	}
	return b.String()
}

// methodNames summarizes the credential classes the ladder tried.
func methodNames(methods []ssh.AuthMethod) string {
	if len(methods) == 0 {
		return "no usable credentials"
	}
	// ssh.AuthMethod is opaque; report the count and the shape we built.
	return fmt.Sprintf("%d credential candidates: key/agent/password", len(methods))
}

func roundMS(d time.Duration) string {
	if d < time.Millisecond {
		return d.Round(time.Microsecond).String()
	}
	return d.Round(time.Millisecond).String()
}

func maxDur(ds []time.Duration) time.Duration {
	var m time.Duration
	for _, d := range ds {
		if d > m {
			m = d
		}
	}
	return m
}

// ── tool layer ──────────────────────────────────────────────────────────────

type SshDiagnoseParams struct {
	SessionID     string `json:"session_id,omitempty" jsonschema:"Diagnose an OPEN session instead of a new connection: probes the live transport (keepalive round trip), channel setup and the SFTP subsystem, and tells you whether the session or the network died."`
	Server        string `json:"server,omitempty" jsonschema:"Named server from servers.toml to probe (same merge rules as ssh_open)."`
	Host          string `json:"host,omitempty" jsonschema:"Hostname, IP, or ~/.ssh/config alias to probe."`
	Port          *int   `json:"port,omitempty"`
	User          string `json:"user,omitempty"`
	ProxyJump     string `json:"proxy_jump,omitempty" jsonschema:"When set, the ladder probes only the FIRST hop (the part it can reach directly) and says so."`
	PrivateKey    string `json:"private_key,omitempty"`
	Passphrase    string `json:"passphrase,omitempty"`
	Password      string `json:"password,omitempty" jsonschema:"Only needed to test the auth layer; omit and the ladder will report auth as skipped."`
	UseAgent      *bool  `json:"use_agent,omitempty"`
	UseSSHConfig  *bool  `json:"use_ssh_config,omitempty"`
	TimeoutMS     int64  `json:"timeout_ms,omitempty" jsonschema:"Per-TCP-attempt timeout in milliseconds. Default 3000."`
	Attempts      int    `json:"attempts,omitempty" jsonschema:"TCP connect attempts used to measure loss. Default 3, max 10."`
	TransportOnly bool   `json:"transport_only,omitempty" jsonschema:"Stop after the banner: measures reachability without sending any credential."`
	HostKeyPolicy string `json:"host_key_policy,omitempty" jsonschema:"accept-new (default) reports a changed host key without learning it; off skips the known_hosts comparison entirely. A probe never writes ~/.ssh/known_hosts."`
}

type SshDiagnoseOut struct {
	Target      string       `json:"target,omitempty"`
	SessionID   string       `json:"session_id,omitempty"`
	Verdict     string       `json:"verdict"`
	VerdictCode string       `json:"verdict_code,omitempty"`
	Layers      []ProbeLayer `json:"layers"`
}

// probeParams builds connect parameters for a probe. It merges explicit
// arguments over a servers.toml entry the way ssh_open does, but ignores
// mode/name/PTY size: a probe never touches a session.
func (srv *Server) probeParams(p SshDiagnoseParams) (*ConnectParams, error) {
	var entry *ServerEntry
	if p.Server != "" {
		file, problem := LoadServersVerbose()
		e, ok := file.Servers[p.Server]
		switch {
		case ok:
			entry = &e
		case problem != nil:
			return nil, invalid(fmt.Sprintf("server '%s' not found in %s (registry broken: %s); call ssh_list_servers", p.Server, ServersPath(), *problem))
		default:
			return nil, invalid(fmt.Sprintf("server '%s' not found in %s; call ssh_list_servers", p.Server, ServersPath()))
		}
	}
	host := p.Host
	if host == "" && entry != nil {
		host = entry.Host
	}
	if host == "" {
		return nil, invalid("host is required (or a server= registry entry)")
	}
	port := 0
	if p.Port != nil {
		port = *p.Port
	} else if entry != nil && entry.Port != nil {
		port = *entry.Port
	}
	pick := func(explicit string, get func(*ServerEntry) string) string {
		if explicit != "" {
			return explicit
		}
		if entry != nil {
			return get(entry)
		}
		return ""
	}
	cp := &ConnectParams{
		Host:           host,
		Port:           port,
		User:           pick(p.User, func(e *ServerEntry) string { return e.User }),
		ProxyJump:      pick(p.ProxyJump, func(e *ServerEntry) string { return e.ProxyJump }),
		Password:       pick(p.Password, func(e *ServerEntry) string { return e.Password }),
		PrivateKey:     pick(p.PrivateKey, func(e *ServerEntry) string { return e.PrivateKey }),
		Passphrase:     pick(p.Passphrase, func(e *ServerEntry) string { return e.Passphrase }),
		UseAgent:       defaultTrue(p.UseAgent),
		UseSSHConfig:   defaultTrue(p.UseSSHConfig),
		HostKeyPolicy:  HostKeyAcceptNew,
		ConnectTimeout: 15 * time.Second,
	}
	if entry != nil && entry.UseAgent != nil {
		cp.UseAgent = *entry.UseAgent
	}
	switch p.HostKeyPolicy {
	case "", "accept-new":
		cp.HostKeyPolicy = HostKeyAcceptNew
	case "off":
		cp.HostKeyPolicy = HostKeyOff
	default:
		return nil, invalid(fmt.Sprintf("host_key_policy must be accept-new|off, got '%s'", p.HostKeyPolicy))
	}
	return cp, nil
}

func (srv *Server) sshDiagnose(ctx context.Context, req *mcp.CallToolRequest, p SshDiagnoseParams) (*mcp.CallToolResult, SshDiagnoseOut, error) {
	if p.SessionID != "" {
		return srv.diagnoseSession(p.SessionID)
	}
	cp, err := srv.probeParams(p)
	if err != nil {
		return nil, SshDiagnoseOut{}, err
	}
	r, err := resolve(cp)
	if err != nil {
		return nil, SshDiagnoseOut{}, invalid(err.Error())
	}
	cfg := defaultProbeConfig()
	if p.Attempts > 0 {
		cfg.attempts = min(p.Attempts, 10)
	}
	if p.TimeoutMS > 0 {
		cfg.dialTO = time.Duration(p.TimeoutMS) * time.Millisecond
	}
	cfg.skipAuth = p.TransportOnly

	note := ""
	if jump := strings.TrimSpace(cp.ProxyJump); jump != "" {
		first := strings.TrimSpace(strings.Split(jump, ",")[0])
		r = resolveJump(first, cp)
		note = fmt.Sprintf("proxy_jump is set: this ladder probes the first hop (%s) only — the target behind it is reachable only through ssh_open. ", hostPort(r.host, r.port))
	}
	layers, code, verdict := probeLadder(r, cp, cfg)
	out := SshDiagnoseOut{
		Target:      hostPort(r.host, r.port),
		Verdict:     note + verdict,
		VerdictCode: code,
		Layers:      layers,
	}
	if out.Layers == nil {
		out.Layers = []ProbeLayer{}
	}
	return nil, out, nil
}

// diagnoseSession answers "is the session dead or is the network dead" for a
// session that is already open: session -> transport -> channel -> sftp.
func (srv *Server) diagnoseSession(idOrName string) (*mcp.CallToolResult, SshDiagnoseOut, error) {
	s := srv.sessions.Find(idOrName)
	if s == nil {
		return nil, SshDiagnoseOut{}, invalid(fmt.Sprintf("unknown session '%s'; call ssh_list or ssh_open first", idOrName))
	}
	out := SshDiagnoseOut{SessionID: s.ID, Target: s.Target}
	layers := []ProbeLayer{{Layer: "session", Status: probeOK, Detail: fmt.Sprintf("shell=%s, mode=%s", s.Shell, s.Mode.Label())}}

	if err := s.CheckAlive(); err != nil {
		layers[0].Status = probeFail
		layers[0].Detail = err.Error()
		out.Layers = layers
		out.VerdictCode = CodeTransportDead
		out.Verdict = "the session object itself is already dead — nothing above it can be probed. Re-establish with ssh_reconnect (same credentials, shell state is lost) or ssh_open"
		return nil, out, nil
	}
	if last := s.LastKeepaliveOK(); !last.IsZero() {
		layers[0].Detail += fmt.Sprintf(", last keepalive %s ago", time.Since(last).Round(time.Second))
	}

	ok, ms, err := roundTrip(5*time.Second, func() error {
		_, _, e := s.Client.SendRequest("keepalive@openssh.com", true, nil)
		return e
	})
	if !ok {
		layers = append(layers, ProbeLayer{"transport", probeFail, ms, errText(err)})
		out.Layers = layers
		out.VerdictCode = CodeBlackhole
		out.Verdict = "the transport no longer answers a keepalive: the TCP path is blackholed or reset. The session looks alive only locally. Nothing else can be tested — ssh_reconnect or ssh_open"
		return nil, out, nil
	}
	layers = append(layers, ProbeLayer{"transport", probeOK, ms, "keepalive round trip answered"})

	ok, ms, err = roundTrip(5*time.Second, func() error {
		sess, e := s.Client.NewSession()
		if e == nil {
			sess.Close()
		}
		return e
	})
	if !ok {
		layers = append(layers, ProbeLayer{"channel", probeFail, ms, errText(err)})
		out.Layers = layers
		out.VerdictCode = CodeTransportDead
		out.Verdict = "transport answers but the server refuses a new channel: MaxSessions is exhausted (too many sessions/forwards for this connection) or the account/session policy changed server-side"
		return nil, out, nil
	}
	layers = append(layers, ProbeLayer{"channel", probeOK, ms, "new session channel accepted"})

	ok, ms, err = roundTrip(10*time.Second, func() error {
		sc, e := s.SFTP()
		if e != nil {
			return e
		}
		_, e = sc.Getwd()
		return e
	})
	if !ok {
		layers = append(layers, ProbeLayer{"sftp", probeFail, ms, errText(err)})
		out.Layers = layers
		out.VerdictCode = CodeStalled
		out.Verdict = "channels work but the SFTP subsystem does not: sftp-server is disabled (Subsystem sftp in sshd_config), MaxSessions is exhausted, or the subsystem handshake stalls. Shell commands still work; file tools will not"
		return nil, out, nil
	}
	layers = append(layers, ProbeLayer{"sftp", probeOK, ms, "SFTP subsystem answered"})
	out.Layers = layers
	out.Verdict = "session is healthy: transport, channel setup and SFTP all answer. A failing command is command- or policy-level, not connectivity"
	return nil, out, nil
}

// roundTrip runs fn with its own deadline: a liveness probe that cannot time
// out is how sessions end up looking alive while blackholed.
func roundTrip(d time.Duration, fn func() error) (bool, int64, error) {
	ch := make(chan error, 1)
	start := time.Now()
	go func() { ch <- fn() }()
	select {
	case err := <-ch:
		return err == nil, time.Since(start).Milliseconds(), err
	case <-time.After(d):
		return false, d.Milliseconds(), fmt.Errorf("no answer within %s", d)
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// openFailure turns a failed connect into a diagnosis: the failure class, the
// per-attempt history, and — for transport-class failures — the layer ladder.
// Auth and host-key failures are already self-explanatory and probing them
// again would burn another auth attempt (and can trip fail2ban).
func (srv *Server) openFailure(err error, attempts []OpenAttempt, cp *ConnectParams, withProbe bool) error {
	code, _ := classifyConnError(err)
	if code == "" {
		code = CodeTransportDead
	}
	var b strings.Builder
	b.WriteString(tag(code, err.Error()))
	if len(attempts) > 1 {
		b.WriteString("\nattempts:")
		for _, a := range attempts {
			if a.Error == "" {
				fmt.Fprintf(&b, "\n  #%d ok in %dms", a.Attempt, a.MS)
				continue
			}
			fmt.Fprintf(&b, "\n  #%d failed in %dms: %s", a.Attempt, a.MS, a.Error)
		}
	}
	probeable := code == CodeDialTimeout || code == CodeTransportReset || code == CodeKex || code == CodeTransportDead
	if withProbe && probeable {
		if r, rerr := resolve(cp); rerr == nil {
			layers, vcode, verdict := probeLadder(r, cp, fastProbeConfig())
			b.WriteString("\n" + formatLadder(layers, vcode, verdict))
		}
	}
	return internalMsg(b.String())
}
