package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivatePasswordFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "password")
	if err := os.WriteFile(p, []byte("test-only-private-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	password, err := readPassword(p)
	if err != nil || string(password) != "test-only-private-password" {
		t.Fatal("valid private input rejected")
	}
	clear(password)
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPassword(p); err == nil {
		t.Fatal("publicly readable password accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPassword(link); err == nil {
		t.Fatal("symlink password accepted")
	}
	if _, err := readPassword(dir); err == nil {
		t.Fatal("directory password accepted")
	}
	if err := os.WriteFile(p, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPassword(p); err == nil {
		t.Fatal("short password accepted")
	}
	if err := os.WriteFile(p, make([]byte, 80), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPassword(p); err == nil {
		t.Fatal("oversized password accepted")
	}
}
