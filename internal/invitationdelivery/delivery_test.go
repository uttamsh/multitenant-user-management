package invitationdelivery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestDevelopmentDeliveryBoundary(t *testing.T) {
	private := t.TempDir()
	if err := os.Chmod(private, 0700); err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"production", "staging"} {
		if d, err := NewDevelopmentFiles(env, private); err == nil {
			d.Close()
			t.Fatal("nondevelopment adapter enabled")
		}
	}
	symlink := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(private, symlink); err != nil {
		t.Fatal(err)
	}
	if d, err := NewDevelopmentFiles("test", symlink); err == nil {
		d.Close()
		t.Fatal("symlink accepted")
	}
	if err := os.Chmod(private, 0755); err != nil {
		t.Fatal(err)
	}
	if d, err := NewDevelopmentFiles("test", private); err == nil {
		d.Close()
		t.Fatal("shared directory accepted")
	}
	os.Chmod(private, 0700)
	root := t.TempDir()
	t.Chdir(root)
	inside := filepath.Join(root, "private")
	os.Mkdir(inside, 0700)
	if d, err := NewDevelopmentFiles("test", inside); err == nil {
		d.Close()
		t.Fatal("working-tree delivery accepted")
	}
}
func TestPrivateDeliveryConcurrentAndCancelled(t *testing.T) {
	private := t.TempDir()
	os.Chmod(private, 0700)
	d, err := NewDevelopmentFiles("test", private)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	secret := "test-only-secret-not-an-issued-capability"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = d.Deliver(ctx, Message{Token: secret}); err == nil {
		t.Fatal("cancelled delivery proceeded")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			receipt, err := d.Deliver(context.Background(), Message{InvitationID: "fixture", Recipient: "dev@example.test", Token: secret, Purpose: "invitation"})
			if err != nil || receipt.State != "sent" {
				t.Error("development delivery failed")
			}
		})
	}
	wg.Wait()
	files, err := os.ReadDir(private)
	if err != nil || len(files) != 8 {
		t.Fatal("nonexclusive or missing deliveries")
	}
	for _, entry := range files {
		if strings.Contains(entry.Name(), secret) {
			t.Fatal("secret-bearing filename")
		}
		p := filepath.Join(private, entry.Name())
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("unsafe file mode")
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var m Message
		if json.Unmarshal(b, &m) != nil || m.Token != secret || !strings.Contains(m.Assurance, "no verified mailbox ownership") {
			t.Fatal("missing development assurance boundary")
		}
	}
}
