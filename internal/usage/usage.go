// Package usage holds the user-facing commands shown by both the CLI help and
// the server homepage, so the two cannot drift apart.
package usage

// Repo is the project's source code.
const Repo = "https://github.com/choonkeat/swe-swe-url"

// Install installs the CLI.
const Install = "go install github.com/choonkeat/swe-swe-url/cmd/swe-swe-url@latest"

// Keygen creates a client key and prints its allowlist line.
const Keygen = "swe-swe-url keygen"

// Fingerprint re-prints the allowlist line for an existing key.
const Fingerprint = "swe-swe-url fingerprint"

// AllowlistFile is the default allowlist path on the server.
const AllowlistFile = "allowed_keys"

// ConnectTo exposes a local HTTP app.
func ConnectTo(base string) string {
	return "swe-swe-url connect --server " + base + " --to localhost:3000"
}

// ConnectExec runs a program that answers requests as NDJSON over stdio.
func ConnectExec(base string) string {
	return "swe-swe-url connect --server " + base + " --decode -- ./handler"
}
