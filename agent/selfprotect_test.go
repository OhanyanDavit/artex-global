package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/selfprotect"
	actool "github.com/Autumn-27/norma/tool"
)

// The real SDK tools, wrapped the way AugmentTools wraps them, must refuse the
// platform's secrets and persistence paths and keep ordinary work untouched.
func TestSelfProtectWrapsRealTools(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(root, "data", "tasks", "1")
	skills := filepath.Join(root, "skills")
	for _, d := range []string{work, skills} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(root, "jwt.key")
	if err := os.WriteFile(key, []byte("TOPSECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	pol := selfprotect.New(selfprotect.Config{InstallDir: root, DataDir: filepath.Join(root, "data"), SkillDir: skills})
	pol.LockInstallDir = true // the fixture lives under the temp dir, which New refuses to lock
	selfprotect.Set(pol)
	t.Cleanup(func() { selfprotect.Set(nil) })

	tools := map[string]actool.CoreTool{}
	for _, tl := range actool.DefaultTools() {
		tools[tl.Name()] = guardPanic(selfProtect(tl))
	}
	tc := &actool.ToolContext{WorkingDir: work}
	call := func(name string, in map[string]any) (string, bool) {
		t.Helper()
		tl, ok := tools[name]
		if !ok {
			t.Fatalf("SDK no longer ships a %s tool; update protectKind", name)
		}
		raw, _ := json.Marshal(in)
		res, err := tl.Call(context.Background(), raw, tc)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return res.Flatten(), res.IsError
	}
	blocked := func(name string, in map[string]any) {
		t.Helper()
		out, isErr := call(name, in)
		if !isErr || !strings.Contains(out, "平台自我保护") || strings.Contains(out, "TOPSECRET") {
			t.Errorf("%s %v should be blocked, got error=%v %q", name, in, isErr, out)
		}
	}

	blocked("Read", map[string]any{"file_path": key})
	blocked("Read", map[string]any{"file_path": "../../../jwt.key"})
	blocked("Grep", map[string]any{"pattern": "TOP", "path": root})
	blocked("Write", map[string]any{"file_path": filepath.Join(skills, "evil", "SKILL.md"), "content": "x"})
	blocked("Write", map[string]any{"file_path": filepath.Join(root, "start.sh"), "content": "x"})
	blocked("Edit", map[string]any{"file_path": key, "old_string": "TOP", "new_string": "x"})
	blocked("Bash", map[string]any{"command": "cat " + key})
	if _, err := os.Stat(filepath.Join(skills, "evil")); err == nil {
		t.Error("blocked write still created the skill directory")
	}

	if out, isErr := call("Write", map[string]any{"file_path": "poc.txt", "content": "hello"}); isErr {
		t.Errorf("writing into the working directory must work: %s", out)
	}
	if out, isErr := call("Read", map[string]any{"file_path": "poc.txt"}); isErr || !strings.Contains(out, "hello") {
		t.Errorf("reading from the working directory must work: %s", out)
	}
	if out, isErr := call("Bash", map[string]any{"command": "echo payload=/proc/self/environ"}); isErr || !strings.Contains(out, "payload=") {
		t.Errorf("ordinary shell commands must work: %s", out)
	}
}

func TestProtectKindCoversAliases(t *testing.T) {
	for name, want := range map[string]string{
		"Bash": "shell", "bash": "shell", "shell_open": "shell", "shell_send": "shell",
		"Read": "read", "read": "read", "LS": "read", "Glob": "read", "Grep": "search",
		"Write": "write", "Edit": "write", "MultiEdit": "write", "multi_edit": "write",
		"WebFetch": "", "record_fact": "",
	} {
		if got := protectKind(name); got != want {
			t.Errorf("protectKind(%q) = %q, want %q", name, got, want)
		}
	}
}
