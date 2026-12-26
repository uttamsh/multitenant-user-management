// Package invitationdelivery handles post-commit delivery, not mailbox ownership.
package invitationdelivery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type Message struct {
	InvitationID string `json:"invitation_id"`
	Recipient    string `json:"recipient"`
	Purpose      string `json:"purpose"`
	Token        string `json:"token"`
	Assurance    string `json:"assurance"`
}
type Receipt struct{ State string }
type Adapter interface {
	Kind() string
	Deliver(context.Context, Message) (Receipt, error)
}

// DevelopmentFiles is an explicit local/test fixture. Reading both files is NOT
// proof that a real recipient owns the named mailbox. No production adapter exists.
type DevelopmentFiles struct{ root *os.Root }

func NewDevelopmentFiles(environment, path string) (*DevelopmentFiles, error) {
	if (environment != "development" && environment != "test") || !filepath.IsAbs(path) {
		return nil, errors.New("development delivery requires an explicit private absolute directory")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, errors.New("private delivery directory unavailable")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, errors.New("delivery boundary unavailable")
	}
	cwd, err = filepath.EvalSymlinks(cwd)
	if err != nil {
		return nil, errors.New("delivery boundary unavailable")
	}
	relative, err := filepath.Rel(cwd, resolved)
	if err != nil || relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator))) {
		return nil, errors.New("development delivery must be outside the application working tree")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("delivery directory must exist with private permissions and cannot be a symlink")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, errors.New("private delivery directory unavailable")
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0077 != 0 {
		_ = root.Close()
		return nil, errors.New("private delivery directory changed during opening")
	}
	return &DevelopmentFiles{root: root}, nil
}
func (d *DevelopmentFiles) Kind() string { return "development" }
func (d *DevelopmentFiles) Close() error { return d.root.Close() }
func (d *DevelopmentFiles) Deliver(ctx context.Context, m Message) (Receipt, error) {
	if ctx.Err() != nil {
		return Receipt{}, ctx.Err()
	}
	m.Assurance = "development-only; no verified mailbox ownership"
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return Receipt{}, errors.New("development delivery unavailable")
	}
	f, err := d.root.OpenFile(hex.EncodeToString(b[:])+".json", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return Receipt{}, errors.New("development delivery unavailable")
	}
	err = json.NewEncoder(f).Encode(m)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return Receipt{State: "unknown"}, errors.New("development delivery outcome unknown")
	}
	return Receipt{State: "sent"}, nil
}
