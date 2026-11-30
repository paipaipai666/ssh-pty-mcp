// Failure taxonomy: the tool layer tags errors with a stable code so an agent
// can branch on the failure class (retry? reconnect? fix credentials?) without
// parsing prose. Codes appear verbatim in the message because MCP errors carry
// text, not structured fields.
package main

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// Stable failure codes. Keep them short and greppable.
const (
	CodeDNS            = "E_DNS"
	CodeDialTimeout    = "E_DIAL_TIMEOUT"
	CodeDialRefused    = "E_DIAL_REFUSED"
	CodePathLossy      = "E_PATH_LOSSY"
	CodeNotSSH         = "E_NOT_SSH"
	CodeKex            = "E_KEX"
	CodeHostkey        = "E_HOSTKEY"
	CodeAuth           = "E_AUTH"
	CodeShell          = "E_SHELL"
	CodeTransportReset = "E_TRANSPORT_RESET"
	CodeTransportDead  = "E_TRANSPORT_DEAD"
	CodeBlackhole      = "E_TRANSPORT_BLACKHOLE"
	CodeStalled        = "E_STALLED"
	CodeShortWrite     = "E_SHORT_WRITE"
	CodeUnverified     = "E_UNVERIFIED"
	CodeShellBusy      = "E_SHELL_BUSY"
	CodeLocalTimeout   = "E_TIMEOUT_LOCAL"
)

// tag prefixes a message with its code, e.g. "[E_AUTH] password rejected".
func tag(code, msg string) string {
	if code == "" {
		return msg
	}
	return "[" + code + "] " + msg
}

// tagf is tag with fmt.Sprintf formatting.
func tagf(code, format string, args ...any) string {
	return tag(code, fmt.Sprintf(format, args...))
}

// classifyConnError maps a dial/handshake/auth error onto a code plus whether
// a retry is worth attempting. Only transient transport faults are retryable:
// retrying auth burns MaxAuthTries and can trip fail2ban.
func classifyConnError(err error) (code string, retryable bool) {
	if err == nil {
		return "", false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return CodeDialTimeout, true
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "unable to authenticate"),
		strings.Contains(s, "no supported methods remain"),
		strings.Contains(s, "permission denied"):
		return CodeAuth, false
	case strings.Contains(s, "knownhosts"),
		strings.Contains(s, "host key"),
		strings.Contains(s, "key mismatch"),
		strings.Contains(s, "remote host identification"):
		return CodeHostkey, false
	case strings.Contains(s, "handshake failed"),
		strings.Contains(s, "kex"),
		strings.Contains(s, "no common algorithm"),
		strings.Contains(s, "no matching key exchange"):
		return CodeKex, false
	case strings.Contains(s, "connection reset"),
		strings.Contains(s, "wsarecv"),
		strings.Contains(s, "econnreset"),
		strings.Contains(s, "broken pipe"),
		strings.Contains(s, "connection aborted"),
		strings.Contains(s, "forcibly closed"),
		strings.Contains(s, "connection closed"):
		return CodeTransportReset, true
	case strings.Contains(s, "refused"),
		strings.Contains(s, "unreachable"),
		strings.Contains(s, "no route to host"),
		strings.Contains(s, "no such host"):
		return CodeDialRefused, false
	case strings.Contains(s, "i/o timeout"),
		strings.Contains(s, "timeout"),
		strings.Contains(s, "deadline exceeded"):
		return CodeDialTimeout, true
	case strings.Contains(s, "eof"):
		return CodeTransportReset, true
	}
	return "", false
}
