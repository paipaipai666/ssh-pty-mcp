# Releasing

1. Bump nothing — the version comes from the git tag.
2. Tag: `git tag v0.5.0 && git push origin v0.5.0`
3. The **Release** workflow runs GoReleaser: builds linux/windows/darwin
   (amd64+arm64), publishes archives + checksums to the GitHub release.
4. `ssh-pty-mcp -version` prints the version (stamped via ldflags, or the
   module version when installed with `go install`).

## MCP Registry submission

The official registry lives at
[modelcontextprotocol/registry](https://github.com/modelcontextprotocol/registry).
A draft server manifest is in `registry/server.json` — **verify it against
the registry's current schema and submission rules before opening the PR**
(the format evolves; check the registry README for the package types it
accepts for binaries). Submission is bound to a GitHub account and should be
opened by the repository owner.
