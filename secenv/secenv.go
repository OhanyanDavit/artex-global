// Package secenv keeps the platform's own secrets out of the environment that
// agent-run subprocesses inherit.
//
// Every shell the agent opens (Bash, shell_open, background tasks, custom tools)
// is spawned with the server's process environment. An agent that has been
// steered by text planted in a target page ("indirect prompt injection") only
// has to run `env` to read the LLM API keys, the database DSN and the admin
// bootstrap password. Scrub moves those values out of the process environment
// into memory at startup; Get serves them to the handful of readers that need
// them. On Linux, Scrub also marks the process non-dumpable so the values cannot
// be read back through /proc/<pid>/environ or /proc/<pid>/mem by a same-uid child.
//
// This is not a sandbox: it removes the cheapest exfiltration path, nothing more.
package secenv

import (
	"os"
	"sort"
	"strings"
	"sync"
)

// KeepEnv names the variable that lists (comma-separated) environment variables
// to leave in place even though they look like secrets — for an operator who
// deliberately wants agent subprocesses or stdio MCP servers to see one.
const KeepEnv = "ARTEX_KEEP_ENV"

// exact lists variables that are always scrubbed (unless kept explicitly).
var exact = map[string]bool{
	"ANTHROPIC_API_KEY":     true,
	"OPENAI_API_KEY":        true,
	"ARTEX_PG_DSN":          true,
	"ARTEX_ADMIN_PASSWORD":  true,
	"ARTEX_SETUP_TOKEN":     true,
	"ARTEX_LLM_PROXY":       true, // may embed proxy credentials
	"POSTGRES_PASSWORD":     true,
	"PGPASSWORD":            true,
	"DATABASE_URL":          true,
	"AWS_ACCESS_KEY_ID":     true,
	"AWS_SECRET_ACCESS_KEY": true,
	"AWS_SESSION_TOKEN":     true,
	"GITHUB_TOKEN":          true,
	"GH_TOKEN":              true,
}

// fragments mark a variable name as secret-looking when contained in it.
var fragments = []string{
	"API_KEY", "APIKEY", "SECRET", "PASSWORD", "PASSWD", "PRIVATE_KEY",
	"CREDENTIAL", "_DSN",
}

var (
	mu       sync.RWMutex
	captured = map[string]string{}
)

// Sensitive reports whether an environment variable name looks like a secret.
func Sensitive(name string) bool {
	up := strings.ToUpper(name)
	if exact[up] {
		return true
	}
	for _, f := range fragments {
		if strings.Contains(up, f) {
			return true
		}
	}
	// "TOKEN" as a whole word only: FOO_TOKEN and FOO_TOKEN_FILE are credentials,
	// ARTEX_BTW_MAX_OUTPUT_TOKENS is a number.
	for _, part := range strings.Split(up, "_") {
		if part == "TOKEN" {
			return true
		}
	}
	return false
}

// Scrub captures every secret-looking variable into memory and removes it from
// the process environment, then hardens the process against memory/environ
// inspection where the OS supports it. It returns the scrubbed names (sorted) so
// the caller can log them — names only, never values. Safe to call more than once.
func Scrub() []string {
	keep := map[string]bool{}
	for _, k := range strings.Split(os.Getenv(KeepEnv), ",") {
		if k = strings.ToUpper(strings.TrimSpace(k)); k != "" {
			keep[k] = true
		}
	}
	receive() // secrets handed over by Reexec, when this is the clean copy
	var names []string
	mu.Lock()
	for _, kv := range os.Environ() {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		name := kv[:i]
		if !Sensitive(name) || keep[strings.ToUpper(name)] {
			continue
		}
		captured[name] = kv[i+1:]
		names = append(names, name)
	}
	mu.Unlock()
	for _, n := range names {
		_ = os.Unsetenv(n)
	}
	hardenProcess()
	mu.RLock()
	names = names[:0]
	for n := range captured {
		names = append(names, n)
	}
	mu.RUnlock()
	sort.Strings(names)
	return names
}

// Get returns a variable's value: the captured one if Scrub removed it, else the
// live environment. Readers of secret configuration use this instead of
// os.Getenv so they keep working after Scrub.
func Get(name string) string {
	mu.RLock()
	v, ok := captured[name]
	mu.RUnlock()
	if ok {
		return v
	}
	return os.Getenv(name)
}

// Filter returns env ("KEY=VALUE" entries) without secret-looking variables. Use
// it for a subprocess environment assembled from something other than the
// (already scrubbed) process environment.
func Filter(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if i := strings.IndexByte(kv, '='); i > 0 && Sensitive(kv[:i]) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// reset clears captured state (tests only).
func reset() {
	mu.Lock()
	captured = map[string]string{}
	mu.Unlock()
}
