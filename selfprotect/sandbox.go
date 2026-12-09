package selfprotect

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
)

// Shell sandbox (opt-in: ARTEX_SANDBOX=1).
//
// The policy checks in policy.go are exact for the file tools, but a shell
// command is free text: `cat ~/.ssh/id_rsa` and a path-traversal payload sent
// to the target look the same to a string match. The only reliable way to keep
// an agent shell away from the platform is to have the operating system refuse.
//
// The agent SDK starts every shell as `bash -c <command>`, resolving `bash`
// through this process's PATH. InstallShellSandbox puts a small launcher named
// `bash` first on that PATH. The launcher restores the original PATH (so
// nothing below it is affected) and starts the real bash confined:
//
//   - macOS: under sandbox-exec with a deny-list profile generated from the
//     Policy — credential directories unreadable, install dir / skills / startup
//     files unwritable, other processes' arguments and environment unreadable.
//     Everything else stays allowed, so ordinary tooling keeps working.
//   - Linux, when the server runs as root (the Docker image): as a separate
//     unprivileged user, keeping only CAP_NET_RAW/CAP_NET_BIND_SERVICE so raw
//     scans still work. Ordinary file permissions then protect jwt.key, the
//     binary, the skills and /proc/<pid>/environ of the root-owned processes.
//
// It is opt-in because it changes what agent commands can do (on Linux they
// lose root: no apt-get, no writes outside the working directory and /tmp).

// SandboxEnv turns the shell sandbox on ("1", "true", "on", "yes").
const SandboxEnv = "ARTEX_SANDBOX"

// SandboxUserEnv names the unprivileged Linux user agent shells run as.
const SandboxUserEnv = "ARTEX_SANDBOX_USER"

// DefaultSandboxUser is created by the Dockerfile.
const DefaultSandboxUser = "artex-agent"

// SandboxRequested reports whether the operator asked for the shell sandbox.
func SandboxRequested() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(SandboxEnv))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// InstallShellSandbox writes the launcher and prepends its directory to PATH.
// It returns a one-line description of what is enforced. On any error nothing
// is changed and agent shells keep running unconfined — the caller must log it
// loudly, since the operator asked for a protection that is not in effect.
//
// The launcher directory is added to p.NoWriteDirs so the file tools cannot
// replace it; call Set(p) after this.
func InstallShellSandbox(p *Policy, dataDir string) (string, error) {
	if p == nil {
		return "", errors.New("no policy")
	}
	realBash, err := exec.LookPath("bash")
	if err != nil {
		return "", fmt.Errorf("bash not found: %w", err)
	}
	if realBash, err = filepath.Abs(realBash); err != nil {
		return "", err
	}
	origPath := os.Getenv("PATH")

	var script, profile, desc string
	dir, err := os.MkdirTemp("", "artex-sandbox-")
	if err != nil {
		return "", err
	}
	dir = canon(dir)
	fail := func(e error) (string, error) { _ = os.RemoveAll(dir); return "", e }

	switch runtime.GOOS {
	case "darwin":
		sbx, err := exec.LookPath("sandbox-exec")
		if err != nil {
			return fail(fmt.Errorf("sandbox-exec not found: %w", err))
		}
		profilePath := filepath.Join(dir, "agent.sb")
		pp := *p
		pp.NoWriteDirs = append(append([]string{}, p.NoWriteDirs...), dir)
		profile = darwinProfile(&pp)
		if err := os.WriteFile(profilePath, []byte(profile), 0o644); err != nil {
			return fail(err)
		}
		// Refuse to enable a profile the OS cannot load: every command would fail.
		if out, err := exec.Command(sbx, "-f", profilePath, "/usr/bin/true").CombinedOutput(); err != nil {
			return fail(fmt.Errorf("sandbox profile rejected: %v: %s", err, strings.TrimSpace(string(out))))
		}
		script = darwinLauncher(origPath, sbx, profilePath, realBash)
		desc = "macOS sandbox-exec deny-list profile " + profilePath
	case "linux":
		if os.Geteuid() != 0 {
			return fail(errors.New("the Linux sandbox needs the server to run as root (it starts agent shells as a separate unprivileged user); nothing to do for a non-root server"))
		}
		name := strings.TrimSpace(os.Getenv(SandboxUserEnv))
		if name == "" {
			name = DefaultSandboxUser
		}
		u, err := user.Lookup(name)
		if err != nil {
			return fail(fmt.Errorf("sandbox user %q does not exist (create it, or set %s): %w", name, SandboxUserEnv, err))
		}
		if u.Uid == "0" {
			return fail(fmt.Errorf("sandbox user %q is root", name))
		}
		setpriv, err := exec.LookPath("setpriv")
		if err != nil {
			return fail(fmt.Errorf("setpriv (util-linux) not found: %w", err))
		}
		home := u.HomeDir
		if st, err := os.Stat(home); err != nil || !st.IsDir() {
			home = "/tmp"
		}
		script = linuxLauncher(origPath, setpriv, realBash, u.Uid, u.Gid, name, home, canon(dataDir))
		desc = "agent shells run as user " + name + " (uid " + u.Uid + ")"
	default:
		return fail(fmt.Errorf("no shell sandbox for %s", runtime.GOOS))
	}

	if err := os.Chmod(dir, 0o755); err != nil { // the sandbox user must be able to exec the launcher
		return fail(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bash"), []byte(script), 0o755); err != nil {
		return fail(err)
	}
	if err := os.Setenv("PATH", dir+string(os.PathListSeparator)+origPath); err != nil {
		return fail(err)
	}
	p.NoWriteDirs = append(p.NoWriteDirs, dir)
	return desc, nil
}

// shq single-quotes s for /bin/sh.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func darwinLauncher(origPath, sandboxExec, profile, bash string) string {
	return "#!/bin/sh\n" +
		"# ARTEX agent-shell launcher (generated at startup; see selfprotect/sandbox.go)\n" +
		"PATH=" + shq(origPath) + "; export PATH\n" +
		"exec " + shq(sandboxExec) + " -f " + shq(profile) + " " + shq(bash) + ` "$@"` + "\n"
}

func linuxLauncher(origPath, setpriv, bash, uid, gid, name, home, dataDir string) string {
	return "#!/bin/sh\n" +
		"# ARTEX agent-shell launcher (generated at startup; see selfprotect/sandbox.go)\n" +
		"PATH=" + shq(origPath) + "; export PATH\n" +
		`if [ "$(id -u)" != 0 ]; then exec ` + shq(bash) + ` "$@"; fi` + "\n" +
		"# hand the task working directory to the sandbox user (first use only)\n" +
		`case "$PWD/" in ` + shq(dataDir) + `/*) [ "$(stat -c %u . 2>/dev/null)" = ` + shq(uid) + ` ] || chown -hR ` + shq(uid+":"+gid) + ` . 2>/dev/null ;; esac` + "\n" +
		"HOME=" + shq(home) + "; USER=" + shq(name) + "; LOGNAME=" + shq(name) + "; export HOME USER LOGNAME\n" +
		"NMAP_PRIVILEGED=1; export NMAP_PRIVILEGED\n" +
		"exec " + shq(setpriv) + " --reuid=" + shq(uid) + " --regid=" + shq(gid) + " --init-groups" +
		" --inh-caps=-all,+net_raw,+net_bind_service --ambient-caps=-all,+net_raw,+net_bind_service " +
		shq(bash) + ` "$@"` + "\n"
}

// sbq quotes s as a sandbox profile (SBPL) string literal.
func sbq(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// darwinProfile renders the Policy as a sandbox-exec profile: allow everything,
// then deny the protected paths. Later rules win, which is how the data
// directory is re-allowed inside the write-protected install directory.
func darwinProfile(p *Policy) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n")
	// `ps eww` and friends read other processes' arguments and initial
	// environment through this sysctl; the server's holds its secrets.
	b.WriteString("(deny sysctl-read (sysctl-name \"kern.procargs2\"))\n")
	list := func(op string, files, dirs []string) {
		if len(files)+len(dirs) == 0 {
			return
		}
		b.WriteString("(deny " + op)
		for _, f := range files {
			b.WriteString("\n  (literal " + sbq(f) + ")")
		}
		for _, d := range dirs {
			b.WriteString("\n  (subpath " + sbq(d) + ")")
		}
		b.WriteString(")\n")
	}
	list("file-read*", p.SecretFiles, p.SecretDirs)
	writeDirs := append([]string{}, p.NoWriteDirs...)
	writeDirs = append(writeDirs, p.SecretDirs...)
	if p.LockInstallDir {
		writeDirs = append(writeDirs, p.InstallDir)
	}
	list("file-write*", append(append([]string{}, p.NoWriteFile...), p.SecretFiles...), writeDirs)
	if p.LockInstallDir && len(p.Writable) > 0 {
		b.WriteString("(allow file-write*")
		for _, d := range p.Writable {
			if under(d, p.InstallDir) {
				b.WriteString("\n  (subpath " + sbq(d) + ")")
			}
		}
		b.WriteString(")\n")
		// ...but never the secrets, wherever they sit.
		list("file-write*", p.SecretFiles, nil)
	}
	return b.String()
}
