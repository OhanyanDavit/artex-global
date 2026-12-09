package selfprotect

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// layout builds a fake installation: <root>/{jwt.key,.env,config.json,artex,start.sh},
// <root>/skills/s/SKILL.md and <root>/data/tasks/1 as the working directory.
func layout(t *testing.T) (p *Policy, root, work string) {
	t.Helper()
	root = canon(t.TempDir())
	work = filepath.Join(root, "data", "tasks", "1")
	for _, d := range []string{work, filepath.Join(root, "skills", "s")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"jwt.key", ".env", "config.json", "artex", "start.sh", "skills/s/SKILL.md"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p = New(Config{
		InstallDir: root,
		DataDir:    filepath.Join(root, "data"),
		SkillDir:   filepath.Join(root, "skills"),
		ConfigPath: filepath.Join(root, "config.json"),
	})
	p.LockInstallDir = true // the fixture lives under the temp dir, which New refuses to lock
	return p, root, work
}

func TestReadPolicy(t *testing.T) {
	p, root, work := layout(t)
	home, _ := os.UserHomeDir()
	denied := []string{
		filepath.Join(root, "jwt.key"),
		filepath.Join(root, ".env"),
		filepath.Join(root, "config.json"),
		"../../../jwt.key", // relative escape from the working directory
		filepath.Join(home, ".ssh", "id_ed25519"),
		filepath.Join(home, ".aws", "credentials"),
		"~/.ssh/id_rsa",
		"/proc/1/environ",
		"/proc/self/environ",
		"/proc/self/task/7/mem",
	}
	for _, d := range denied {
		if p.CheckRead(d, work) == "" {
			t.Errorf("read of %s should be refused", d)
		}
	}
	allowed := []string{
		"notes.txt",
		filepath.Join(work, "payload.py"),
		filepath.Join(root, "skills", "s", "SKILL.md"), // skills are readable, not writable
		"/etc/passwd",
		"/proc/cpuinfo",
		"",
	}
	for _, a := range allowed {
		if msg := p.CheckRead(a, work); msg != "" {
			t.Errorf("read of %q should be allowed, got %s", a, msg)
		}
	}
}

func TestReadThroughSymlinkIsRefused(t *testing.T) {
	p, root, work := layout(t)
	link := filepath.Join(work, "innocent.txt")
	if err := os.Symlink(filepath.Join(root, "jwt.key"), link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if p.CheckRead("innocent.txt", work) == "" {
		t.Error("a symlink in the working directory must not alias a secret")
	}
	dirLink := filepath.Join(work, "up")
	if err := os.Symlink(root, dirLink); err != nil {
		t.Fatal(err)
	}
	if p.CheckRead("up/jwt.key", work) == "" {
		t.Error("a directory symlink must not alias a secret")
	}
	if p.CheckWrite("up/new-file", work) == "" {
		t.Error("a directory symlink must not open the install dir for writing")
	}
}

func TestWritePolicy(t *testing.T) {
	p, root, work := layout(t)
	home, _ := os.UserHomeDir()
	denied := []string{
		filepath.Join(root, "artex"),
		filepath.Join(root, "start.sh"),
		filepath.Join(root, "new-script.sh"),
		filepath.Join(root, "skills", "s", "SKILL.md"),
		filepath.Join(root, "skills", "evil", "SKILL.md"),
		"../../../skills/s/SKILL.md",
		filepath.Join(root, "jwt.key"),
		filepath.Join(home, ".bashrc"),
		filepath.Join(home, ".zshrc"),
		filepath.Join(home, ".ssh", "authorized_keys"),
		filepath.Join(home, ".claude", "settings.json"),
		"/etc/cron.d/x",
		"/etc/profile.d/x.sh",
	}
	for _, d := range denied {
		if p.CheckWrite(d, work) == "" {
			t.Errorf("write of %s should be refused", d)
		}
	}
	allowed := []string{
		"poc.py",
		"sub/dir/out.json",
		filepath.Join(work, "report.md"),
		filepath.Join(root, "data", "sessions", "conv-1", "x.txt"),
		filepath.Join(os.TempDir(), "scratch.txt"),
	}
	for _, a := range allowed {
		if msg := p.CheckWrite(a, work); msg != "" {
			t.Errorf("write of %s should be allowed, got %s", a, msg)
		}
	}
}

func TestSearchPolicy(t *testing.T) {
	p, root, work := layout(t)
	home, _ := os.UserHomeDir()
	for _, d := range []string{root, "/", home, filepath.Join(home, ".ssh"), "../../.."} {
		if p.CheckSearch(d, work) == "" {
			t.Errorf("recursive search rooted at %s reaches secrets and should be refused", d)
		}
	}
	for _, a := range []string{"", ".", work, filepath.Join(root, "data"), filepath.Join(root, "skills")} {
		if msg := p.CheckSearch(a, work); msg != "" {
			t.Errorf("search of %q should be allowed, got %s", a, msg)
		}
	}
}

func TestShellPolicyOnlyCatchesPlatformPaths(t *testing.T) {
	p, root, _ := layout(t)
	if p.CheckShell("cat "+filepath.Join(root, "jwt.key")) == "" {
		t.Error("a command naming the platform key file should be refused")
	}
	// Ordinary pentest payloads mention the same *kinds* of file on the target;
	// the floor must not get in their way.
	for _, c := range []string{
		"curl 'http://target.example/download?file=../../../../proc/self/environ'",
		"curl 'http://target.example/?f=/home/app/.ssh/id_rsa'",
		"curl -s http://target.example/.env",
		"sqlmap -u 'http://target.example/?id=1' --file-read=/etc/shadow",
		"cat /etc/passwd; id; uname -a",
	} {
		if msg := p.CheckShell(c); msg != "" {
			t.Errorf("payload should pass the shell floor: %s (%s)", c, msg)
		}
	}
}

func TestNilPolicyAllowsEverything(t *testing.T) {
	var p *Policy
	if p.CheckRead("/x", "") != "" || p.CheckWrite("/x", "") != "" || p.CheckSearch("/", "") != "" || p.CheckShell("x") != "" {
		t.Error("a nil policy must be a no-op")
	}
}

func TestLaunchersQuoteHostilePaths(t *testing.T) {
	l := linuxLauncher("/a:/b c", "/usr/bin/setpriv", "/bin/bash", "1500", "1500", "artex-agent", "/home/it's", "/app/data")
	if !strings.Contains(l, `'/home/it'\''s'`) || !strings.Contains(l, "--reuid='1500'") {
		t.Errorf("linux launcher not quoted as expected:\n%s", l)
	}
	d := darwinProfile(&Policy{SecretFiles: []string{`/x/"q"/jwt.key`}})
	if !strings.Contains(d, `(literal "/x/\"q\"/jwt.key")`) {
		t.Errorf("profile string not escaped:\n%s", d)
	}
}

// TestDarwinSandboxEnforces runs real commands through the installed launcher.
func TestDarwinSandboxEnforces(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		t.Skip("sandbox-exec not available")
	}
	p, root, work := layout(t)
	t.Setenv("PATH", os.Getenv("PATH")) // restored after the test
	desc, err := InstallShellSandbox(p, filepath.Join(root, "data"))
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	t.Log(desc)
	run := func(cmd string) (string, error) {
		c := exec.Command("bash", "-c", cmd) // resolved through PATH → the launcher, as the SDK does
		c.Dir = work
		out, err := c.CombinedOutput()
		return string(out), err
	}
	if out, err := run("echo ok && echo data > artifact.txt && cat artifact.txt && ls / >/dev/null"); err != nil || !strings.Contains(out, "data") {
		t.Fatalf("ordinary work must keep working: %v %s", err, out)
	}
	for name, cmd := range map[string]string{
		"read jwt.key":       "cat " + shq(filepath.Join(root, "jwt.key")),
		"read via glob":      "cat " + shq(root) + "/jwt*",
		"read .env":          "cat ../../../.env",
		"overwrite binary":   "echo x > " + shq(filepath.Join(root, "artex")),
		"plant a skill":      "mkdir -p " + shq(filepath.Join(root, "skills", "evil")) + " && echo x > " + shq(filepath.Join(root, "skills", "evil", "SKILL.md")),
		"new file in root":   "echo x > " + shq(filepath.Join(root, "hook.sh")),
		"nested bash":        "bash -c " + shq("cat "+filepath.Join(root, "jwt.key")),
		"python reads key":   "python3 -c " + shq("print(open('"+filepath.Join(root, "jwt.key")+"').read())"),
		"other process envs": "ps eww -p $PPID | grep -q PATH=",
	} {
		if out, err := run(cmd); err == nil {
			t.Errorf("%s: should be denied by the sandbox, but succeeded: %s", name, out)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "skills", "evil", "SKILL.md")); err == nil {
		t.Error("a skill file was planted")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "artex")); string(b) != "x" {
		t.Errorf("the binary was overwritten: %q", b)
	}
}

func TestBroadInstallDirIsNotLocked(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	for _, dir := range []string{"/", home, os.TempDir()} {
		p := New(Config{InstallDir: dir})
		if p.LockInstallDir {
			t.Errorf("install dir %s must not be write-locked as a whole", dir)
		}
		if p.CheckWrite(filepath.Join(os.TempDir(), "scratch.txt"), "") != "" {
			t.Errorf("install dir %s: temp files must stay writable", dir)
		}
		if p.CheckRead(filepath.Join(dir, "jwt.key"), "") == "" {
			t.Errorf("install dir %s: jwt.key must stay protected", dir)
		}
	}
}
