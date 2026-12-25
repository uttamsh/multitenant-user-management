// platform-admin is an explicit local operator command, not an HTTP API.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/uttam/multitenant-user-management/internal/config"
	"github.com/uttam/multitenant-user-management/internal/database"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
)

func main() {
	approved := flag.Bool("administrative", false, "explicitly authorize this trusted operator mutation")
	action := flag.String("action", "", "bootstrap, suspend, or reactivate")
	operator := flag.String("operator-ref", "", "non-secret operator provenance, not independently verified identity")
	email := flag.String("email", "", "initial platform email (bootstrap only)")
	name := flag.String("display-name", "", "initial display name (bootstrap only)")
	passwordFile := flag.String("password-file", "", "private regular file containing bootstrap password; never a command-line password")
	userID := flag.String("user-id", "", "platform UUID (status operations only)")
	version := flag.Int64("expected-version", 0, "current platform user version (status operations only)")
	flag.Parse()
	if flag.NArg() != 0 || !*approved || !(audit.Operator{Reference: *operator}).Valid() {
		fail()
	}
	bootstrap := *action == "bootstrap"
	if (bootstrap && (*email == "" || *name == "" || *passwordFile == "" || *userID != "" || *version != 0)) ||
		(!bootstrap && ((*action != "suspend" && *action != "reactivate") || *userID == "" || *version < 1 || *email != "" || *name != "" || *passwordFile != "")) {
		fail()
	}
	var password []byte
	var err error
	if bootstrap {
		password, err = readPassword(*passwordFile)
		if err != nil {
			fail()
		}
		defer clear(password)
	}
	cfg, err := config.Load()
	if err != nil {
		fail()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := database.Open(ctx, cfg.DatabaseURL, cfg.DBMaxConns, cfg.DBTimeout)
	if err != nil {
		fail()
	}
	defer pool.Close()
	if err := database.RequirePlatformSchema(ctx, pool, cfg.DBTimeout); err != nil {
		fail()
	}
	repo := platformauth.NewRepository(pool)
	service := platformauth.NewOperatorService(repo)
	var user platformauth.User
	if bootstrap {
		user, err = service.Bootstrap(ctx, platformauth.BootstrapRequest{Approved: true, Email: *email, DisplayName: *name, Password: password, Operator: audit.Operator{Reference: *operator}})
	} else {
		status := "suspended"
		if *action == "reactivate" {
			status = "active"
		}
		user, err = service.SetStatus(ctx, true, *userID, status, *version, audit.Operator{Reference: *operator})
	}
	if err != nil {
		fail()
	}
	fmt.Printf("Platform operator action complete: user %s, status %s, version %d\n", user.ID, user.Status, user.Version)
}

func fail() {
	fmt.Fprintln(os.Stderr, "platform operator action refused or failed; verify explicit approval, private input, schema and current state; no credentials are displayed")
	os.Exit(1)
}

func readPassword(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("password requires a private regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("password file unavailable")
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() || after.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("password file changed or is not private")
	}
	password, err := io.ReadAll(io.LimitReader(f, 74))
	if err != nil {
		clear(password)
		return nil, errors.New("password file could not be read")
	}
	if len(password) > 0 && password[len(password)-1] == '\n' {
		password = password[:len(password)-1]
	}
	if len(password) < 12 || len(password) > 72 {
		clear(password)
		return nil, errors.New("invalid password length")
	}
	return password, nil
}
