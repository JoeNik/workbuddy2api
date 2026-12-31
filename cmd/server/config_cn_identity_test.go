package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigCNIdentity(t *testing.T) {
	t.Setenv("WB2A_CN_IDENTITY", "")
	c, err := Load("")
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if c.Upstream.CNIdentity != "cli" {
		t.Errorf("default CNIdentity = %q, want cli", c.Upstream.CNIdentity)
	}

	dir := t.TempDir()
	fp := filepath.Join(dir, "config.json")
	if err := os.WriteFile(fp, []byte(`{"upstream":{"cn_identity":"desktop"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(fp)
	if err != nil || c2.Upstream.CNIdentity != "desktop" {
		t.Errorf("file desktop CNIdentity = %q err=%v", c2.Upstream.CNIdentity, err)
	}

	// env 覆盖 JSON。
	t.Setenv("WB2A_CN_IDENTITY", "cli")
	c3, err := Load(fp)
	if err != nil || c3.Upstream.CNIdentity != "cli" {
		t.Errorf("env override CNIdentity = %+v err=%v", c3.Upstream.CNIdentity, err)
	}

	// 大小写/空白归一。
	t.Setenv("WB2A_CN_IDENTITY", " Desktop ")
	c4, err := Load("")
	if err != nil || c4.Upstream.CNIdentity != "desktop" {
		t.Errorf("normalized CNIdentity = %q err=%v", c4.Upstream.CNIdentity, err)
	}

	// 非法值拒绝启动（fail fast）。
	t.Setenv("WB2A_CN_IDENTITY", "windows")
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "cn_identity") {
		t.Errorf("invalid cn_identity err = %v, want cn_identity error", err)
	}
}
