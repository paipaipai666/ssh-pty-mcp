// MCP server giving AI agents fluent SSH: persistent PTY sessions, virtual
// keyboard, screen model, SFTP.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"runtime/debug"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// version is stamped by goreleaser (-X main.version={{.Version}}) and
// falls back to module build info when installed via `go install`.
var version = "dev"

func currentVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	logLevel := flag.String("log-level", "warn", "log filter (warn|info|debug); logs go to stderr only")
	auditLog := flag.String("audit-log", "", "audit log path (JSONL); default ~/.ssh-pty-mcp/audit.jsonl")
	maxSessions := flag.Int("max-sessions", 16, "maximum concurrent SSH sessions")
	flag.Parse()

	if *showVersion {
		fmt.Println(currentVersion())
		return
	}

	_ = logLevel // Go's log package writes to stderr; the flag is kept for CLI parity.

	path := *auditLog
	if path == "" {
		path = DefaultAuditPath()
	}
	audit := NewAuditLog(path)

	srv := NewServer(&SessionManager{}, audit, *maxSessions)
	s := mcp.NewServer(&mcp.Implementation{
		Name:    "ssh-pty-mcp",
		Version: currentVersion(),
	}, nil)
	RegisterTools(s, srv)

	if err := s.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatalf("failed to start MCP server: %v", err)
	}
}
