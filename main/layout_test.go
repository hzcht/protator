package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNestedLayoutWarning pins the stale-duplicate guard: from the checkout
// root (a .git directory) there is nothing to say, from a subdirectory of one
// the service is about to resolve config/ and data/ in the wrong place.
func TestNestedLayoutWarning(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(root, "main")
	if err := os.Mkdir(nested, 0o755); err != nil {
		t.Fatal(err)
	}

	if msg := nestedLayoutWarning(root); msg != "" {
		t.Fatalf("root warned: %q", msg)
	}
	msg := nestedLayoutWarning(nested)
	if !strings.Contains(msg, "subdirectory") || !strings.Contains(msg, nested) {
		t.Fatalf("nested warning = %q", msg)
	}
}

func TestNestedLayoutWarningWithoutGit(t *testing.T) {
	if msg := nestedLayoutWarning(t.TempDir()); msg != "" {
		t.Fatalf("plain directory warned: %q", msg)
	}
}
