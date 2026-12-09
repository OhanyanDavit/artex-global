package secenv

import (
	"os"
	"testing"
)

func TestScrubRemovesSecretsButKeepsThemReadable(t *testing.T) {
	t.Cleanup(reset)
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-test")
	t.Setenv("ARTEX_PG_DSN", "postgres://u:p@h/db")
	t.Setenv("SOME_VENDOR_API_KEY", "v")
	t.Setenv("ARTEX_LANG", "en")
	t.Setenv("PATH", os.Getenv("PATH"))

	names := Scrub()

	for _, k := range []string{"ANTHROPIC_API_KEY", "ARTEX_PG_DSN", "SOME_VENDOR_API_KEY"} {
		if v, ok := os.LookupEnv(k); ok {
			t.Errorf("%s still in process env (%q)", k, v)
		}
		found := false
		for _, n := range names {
			found = found || n == k
		}
		if !found {
			t.Errorf("%s not reported as scrubbed: %v", k, names)
		}
	}
	if got := Get("ANTHROPIC_API_KEY"); got != "sk-ant-test" {
		t.Errorf("Get after Scrub = %q", got)
	}
	if got := Get("ARTEX_PG_DSN"); got != "postgres://u:p@h/db" {
		t.Errorf("Get DSN after Scrub = %q", got)
	}
	if os.Getenv("ARTEX_LANG") != "en" || os.Getenv("PATH") == "" {
		t.Error("non-secret variables must be left alone")
	}
}

func TestKeepEnvOptOut(t *testing.T) {
	t.Cleanup(reset)
	t.Setenv("MY_TOOL_TOKEN", "keepme")
	t.Setenv("OTHER_TOKEN", "drop")
	t.Setenv(KeepEnv, "my_tool_token")
	Scrub()
	if os.Getenv("MY_TOOL_TOKEN") != "keepme" {
		t.Error("kept variable was scrubbed")
	}
	if _, ok := os.LookupEnv("OTHER_TOKEN"); ok {
		t.Error("unkept secret survived")
	}
}

func TestGetFallsBackToLiveEnv(t *testing.T) {
	t.Cleanup(reset)
	t.Setenv("OPENAI_API_KEY", "live")
	if Get("OPENAI_API_KEY") != "live" {
		t.Error("Get must read the live environment when nothing was captured")
	}
}

func TestFilter(t *testing.T) {
	got := Filter([]string{"PATH=/bin", "OPENAI_API_KEY=x", "HTTP_PROXY=http://127.0.0.1:1", "DB_PASSWORD=y", "broken"})
	want := []string{"PATH=/bin", "HTTP_PROXY=http://127.0.0.1:1", "broken"}
	if len(got) != len(want) {
		t.Fatalf("Filter = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Filter = %v, want %v", got, want)
		}
	}
}
