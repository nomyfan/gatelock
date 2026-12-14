package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func init() { workFactor = 10 }

// fakeAuth answers as the user would: confirming unless deny is set, and
// giving the passphrases queued, then pass.
type fakeAuth struct {
	mu       sync.Mutex
	deny     bool
	pass     string
	queue    []string
	retries  []bool
	confirms atomic.Int32
	asks     atomic.Int32
	// hold, if not nil, keeps ConfirmUser waiting until it is closed.
	hold chan struct{}
	// prompts are those ConfirmUser was asked.
	prompts []Prompt
}

func (a *fakeAuth) ConfirmUser(ctx context.Context, p Prompt) error {
	a.confirms.Add(1)
	a.mu.Lock()
	a.prompts = append(a.prompts, p)
	a.mu.Unlock()
	if a.hold != nil {
		select {
		case <-a.hold:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if a.deny {
		return ErrDenied
	}
	return nil
}

func (a *fakeAuth) AskPassphrase(ctx context.Context, vault, reason string, retry bool) ([]byte, error) {
	a.asks.Add(1)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.retries = append(a.retries, retry)
	if a.deny {
		return nil, ErrDenied
	}
	if len(a.queue) > 0 {
		p := a.queue[0]
		a.queue = a.queue[1:]
		return []byte(p), nil
	}
	return []byte(a.pass), nil
}

type fakeKeychain struct {
	mu      sync.Mutex
	items   map[string]string
	failSet bool
}

func (k *fakeKeychain) Get(account string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, ok := k.items[account]
	if !ok {
		return nil, errors.New("not found")
	}
	return []byte(v), nil
}

func (k *fakeKeychain) Set(account string, secret []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.failSet {
		return errors.New("keychain unavailable")
	}
	k.items[account] = string(secret)
	return nil
}

func (k *fakeKeychain) Delete(account string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.items, account)
	return nil
}

// only returns the single item a keychain holds.
func (k *fakeKeychain) only(t *testing.T) (account, secret string) {
	t.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.items) != 1 {
		t.Fatalf("keychain holds %d items", len(k.items))
	}
	for a, s := range k.items {
		return a, s
	}
	return
}

func TestCreateSetResolveWithKeychain(t *testing.T) {
	dir := t.TempDir()
	kc := &fakeKeychain{items: map[string]string{}}
	auth := &fakeAuth{}
	v, err := Open(dir, kc, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Create("prod-api", []byte("correct horse"), true, Policy{Mode: Every}); err != nil {
		t.Fatal(err)
	}
	if err := v.SetEnv("prod-api", "TOKEN", []byte("sk_live_123")); err != nil {
		t.Fatal(err)
	}
	if err := v.SetEnv("prod-api", "PORT", []byte("5432")); err != nil {
		t.Fatal(err)
	}
	if err := v.SetSensitive("prod-api", "PORT", false); err != nil {
		t.Fatal(err)
	}

	secrets, err := v.Resolve(context.Background(), "prod-api", "test")
	if err != nil {
		t.Fatal(err)
	}
	want := []Secret{{Key: "PORT", Value: []byte("5432")}, {Key: "TOKEN", Value: []byte("sk_live_123"), Sensitive: true}}
	if len(secrets) != 2 || secrets[0].Key != want[0].Key || !bytes.Equal(secrets[1].Value, want[1].Value) || secrets[0].Sensitive || !secrets[1].Sensitive {
		t.Fatalf("got %+v", secrets)
	}
	if auth.confirms.Load() != 1 || auth.asks.Load() != 0 {
		t.Fatalf("confirms %d, asks %d", auth.confirms.Load(), auth.asks.Load())
	}

	// Nothing on disk shows the value or the passphrase.
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if d.IsDir() {
			return nil
		}
		data, _ := os.ReadFile(path)
		if bytes.Contains(data, []byte("sk_live_123")) || bytes.Contains(data, []byte("correct horse")) {
			t.Errorf("%s holds a secret in the clear", path)
		}
		return nil
	})

	// Reopened, the store has the same vault and values.
	v2, err := Open(dir, kc, auth)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := v2.Vault("prod-api")
	if err != nil || len(vault.Envs) != 2 || !vault.Keychain {
		t.Fatalf("reopened: %+v, %v", vault, err)
	}
	if secrets, err := v2.Resolve(context.Background(), "prod-api", "test"); err != nil || string(secrets[1].Value) != "sk_live_123" {
		t.Fatalf("reopened resolve: %+v, %v", secrets, err)
	}
}

func TestKeysDifferingInCaseAreDistinct(t *testing.T) {
	v, _ := Open(t.TempDir(), &fakeKeychain{items: map[string]string{}}, &fakeAuth{})
	v.Create("dev", []byte("pw"), true, Policy{Mode: Every})
	v.SetEnv("dev", "token", []byte("lower"))
	v.SetEnv("dev", "TOKEN", []byte("upper"))
	secrets, err := v.Resolve(context.Background(), "dev", "test")
	if err != nil || len(secrets) != 2 || string(secrets[0].Value) != "upper" || string(secrets[1].Value) != "lower" {
		t.Fatalf("got %+v, %v", secrets, err)
	}
}

func TestEveryAsksEachRequestEvenConcurrent(t *testing.T) {
	auth := &fakeAuth{hold: make(chan struct{})}
	v, _ := Open(t.TempDir(), &fakeKeychain{items: map[string]string{}}, auth)
	v.Create("dev", []byte("pw"), true, Policy{Mode: Every})

	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			if _, err := v.Resolve(context.Background(), "dev", "test"); err != nil {
				t.Error(err)
			}
		})
	}
	time.Sleep(100 * time.Millisecond)
	// One question at a time.
	if n := auth.confirms.Load(); n != 1 {
		t.Fatalf("%d questions at once", n)
	}
	close(auth.hold)
	wg.Wait()
	if n := auth.confirms.Load(); n != 3 {
		t.Fatalf("confirms %d, want 3", n)
	}
}

func TestTTLSharesOneAuthorizationUntilItExpires(t *testing.T) {
	auth := &fakeAuth{hold: make(chan struct{})}
	v, _ := Open(t.TempDir(), &fakeKeychain{items: map[string]string{}}, auth)
	v.Create("dev", []byte("pw"), true, Policy{Mode: TTL, TTL: time.Second})

	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			if _, err := v.Resolve(context.Background(), "dev", "test"); err != nil {
				t.Error(err)
			}
		})
	}
	time.Sleep(100 * time.Millisecond)
	close(auth.hold)
	wg.Wait()
	if n := auth.confirms.Load(); n != 1 {
		t.Fatalf("confirms %d, want 1", n)
	}
	if vt, _ := v.Vault("dev"); !vt.Unlocked || vt.Expires.IsZero() {
		t.Fatalf("unlocked %v until %v", vt.Unlocked, vt.Expires)
	}
	time.Sleep(1100 * time.Millisecond)
	if vt, _ := v.Vault("dev"); vt.Unlocked {
		t.Fatal("unlocked past its expiry")
	}
	v.Resolve(context.Background(), "dev", "test")
	if n := auth.confirms.Load(); n != 2 {
		t.Fatalf("after expiry confirms %d, want 2", n)
	}
}

func TestSessionLastsUntilLocked(t *testing.T) {
	auth := &fakeAuth{}
	v, _ := Open(t.TempDir(), &fakeKeychain{items: map[string]string{}}, auth)
	v.Create("dev", []byte("pw"), true, Policy{Mode: Session})
	if vt, _ := v.Vault("dev"); vt.Unlocked {
		t.Fatal("unlocked before any Resolve")
	}
	v.Resolve(context.Background(), "dev", "test")
	v.Resolve(context.Background(), "dev", "test")
	if n := auth.confirms.Load(); n != 1 {
		t.Fatalf("confirms %d, want 1", n)
	}
	if vt, _ := v.Vault("dev"); !vt.Unlocked || !vt.Expires.IsZero() {
		t.Fatalf("unlocked %v until %v", vt.Unlocked, vt.Expires)
	}
	v.LockAll()
	if vt, _ := v.Vault("dev"); vt.Unlocked {
		t.Fatal("unlocked after LockAll")
	}
	v.Resolve(context.Background(), "dev", "test")
	if n := auth.confirms.Load(); n != 2 {
		t.Fatalf("after lock confirms %d, want 2", n)
	}
	// Changing the policy locks too.
	v.SetPolicy("dev", Policy{Mode: Session})
	v.Resolve(context.Background(), "dev", "test")
	if n := auth.confirms.Load(); n != 3 {
		t.Fatalf("after policy change confirms %d, want 3", n)
	}
}

func TestWithoutKeychainAsksPassphraseUntilRight(t *testing.T) {
	kc := &fakeKeychain{items: map[string]string{}}
	auth := &fakeAuth{queue: []string{"wrong", "pw"}}
	v, _ := Open(t.TempDir(), kc, auth)
	v.Create("dev", []byte("pw"), false, Policy{Mode: Every})
	if len(kc.items) != 0 {
		t.Fatal("passphrase in keychain")
	}
	if _, err := v.Resolve(context.Background(), "dev", "test"); err != nil {
		t.Fatal(err)
	}
	if auth.confirms.Load() != 0 || len(auth.retries) != 2 || auth.retries[0] || !auth.retries[1] {
		t.Fatalf("confirms %d, retries %v", auth.confirms.Load(), auth.retries)
	}
}

func TestDenied(t *testing.T) {
	auth := &fakeAuth{deny: true}
	v, _ := Open(t.TempDir(), &fakeKeychain{items: map[string]string{}}, auth)
	v.Create("dev", []byte("pw"), true, Policy{Mode: Session})
	if _, err := v.Resolve(context.Background(), "dev", "test"); !errors.Is(err, ErrDenied) {
		t.Fatalf("got %v", err)
	}
	if _, err := v.Resolve(context.Background(), "nope", "test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestCanceledWhileWaitingForAnotherQuestion(t *testing.T) {
	auth := &fakeAuth{hold: make(chan struct{})}
	defer close(auth.hold)
	v, _ := Open(t.TempDir(), &fakeKeychain{items: map[string]string{}}, auth)
	v.Create("a", []byte("pw"), true, Policy{Mode: Every})
	v.Create("b", []byte("pw"), true, Policy{Mode: Every})
	go v.Resolve(context.Background(), "a", "test")
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := v.Resolve(ctx, "b", "test"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
}

func TestMissingOrStaleKeychainItemIsAskedForAndRepaired(t *testing.T) {
	for name, spoil := range map[string]func(kc *fakeKeychain, account string){
		"missing": func(kc *fakeKeychain, account string) { delete(kc.items, account) },
		"stale":   func(kc *fakeKeychain, account string) { kc.items[account] = "old" },
	} {
		kc := &fakeKeychain{items: map[string]string{}}
		auth := &fakeAuth{pass: "pw"}
		v, _ := Open(t.TempDir(), kc, auth)
		v.Create("dev", []byte("pw"), true, Policy{Mode: Every})
		account, _ := kc.only(t)
		spoil(kc, account)

		if _, err := v.Resolve(context.Background(), "dev", "test"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if auth.asks.Load() != 1 {
			t.Fatalf("%s: asks %d", name, auth.asks.Load())
		}
		if _, secret := kc.only(t); secret != "pw" {
			t.Fatalf("%s: keychain holds %q", name, secret)
		}
		v.Resolve(context.Background(), "dev", "test")
		if auth.asks.Load() != 1 {
			t.Fatalf("%s: asked again after repair", name)
		}
	}
}

func TestChangePassphraseWithKeychainFailingRecovers(t *testing.T) {
	kc := &fakeKeychain{items: map[string]string{}}
	auth := &fakeAuth{pass: "new"}
	v, _ := Open(t.TempDir(), kc, auth)
	v.Create("dev", []byte("old"), true, Policy{Mode: Every})
	v.SetEnv("dev", "TOKEN", []byte("value"))

	kc.failSet = true
	if err := v.ChangePassphrase(context.Background(), "dev", []byte("new")); !errors.Is(err, ErrKeychainStale) {
		t.Fatalf("got %v", err)
	}
	kc.failSet = false
	secrets, err := v.Resolve(context.Background(), "dev", "test")
	if err != nil || string(secrets[0].Value) != "value" {
		t.Fatalf("got %+v, %v", secrets, err)
	}
	if auth.asks.Load() != 1 {
		t.Fatalf("asks %d, want 1", auth.asks.Load())
	}
	if _, secret := kc.only(t); secret != "new" {
		t.Fatalf("keychain holds %q", secret)
	}
}

func TestToggleKeychain(t *testing.T) {
	kc := &fakeKeychain{items: map[string]string{}}
	auth := &fakeAuth{pass: "pw"}
	v, _ := Open(t.TempDir(), kc, auth)
	v.Create("dev", []byte("pw"), true, Policy{Mode: Every})

	if err := v.SetKeychain(context.Background(), "dev", false); err != nil {
		t.Fatal(err)
	}
	if len(kc.items) != 0 {
		t.Fatal("keychain item left")
	}
	v.Resolve(context.Background(), "dev", "test")
	if auth.confirms.Load() != 0 || auth.asks.Load() != 1 {
		t.Fatalf("off: confirms %d, asks %d", auth.confirms.Load(), auth.asks.Load())
	}

	if err := v.SetKeychain(context.Background(), "dev", true); err != nil {
		t.Fatal(err)
	}
	if _, secret := kc.only(t); secret != "pw" {
		t.Fatalf("keychain holds %q", secret)
	}
	v.Resolve(context.Background(), "dev", "test")
	if auth.confirms.Load() != 1 || auth.asks.Load() != 2 {
		t.Fatalf("on: confirms %d, asks %d", auth.confirms.Load(), auth.asks.Load())
	}
}

func TestRenameAndDelete(t *testing.T) {
	dir := t.TempDir()
	kc := &fakeKeychain{items: map[string]string{}}
	v, _ := Open(dir, kc, &fakeAuth{})
	v.Create("old", []byte("pw"), true, Policy{Mode: Every})
	v.SetEnv("old", "TOKEN", []byte("value"))
	if err := v.Rename("old", "new"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Create("new", []byte("pw"), false, Policy{Mode: Every}); !errors.Is(err, ErrExists) {
		t.Fatalf("create over renamed: %v", err)
	}
	v2, _ := Open(dir, kc, &fakeAuth{})
	if secrets, err := v2.Resolve(context.Background(), "new", "test"); err != nil || string(secrets[0].Value) != "value" {
		t.Fatalf("after rename: %+v, %v", secrets, err)
	}
	if err := v2.Delete(context.Background(), "new"); err != nil {
		t.Fatal(err)
	}
	if len(v2.Vaults()) != 0 || len(kc.items) != 0 {
		t.Fatal("vault or keychain item left")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("files left: %v", entries)
	}
}

func TestRenameEnv(t *testing.T) {
	dir := t.TempDir()
	auth := &fakeAuth{}
	v, _ := Open(dir, &fakeKeychain{items: map[string]string{}}, auth)
	v.Create("dev", []byte("pw"), true, Policy{Mode: Every})
	v.SetEnv("dev", "TOKEN", []byte("secret"))
	v.SetEnv("dev", "PORT", []byte("5432"))
	v.SetSensitive("dev", "PORT", false)
	// A file left under the new name by a rename that stopped short.
	vt, _ := v.Vault("dev")
	sv := v.vaults["dev"]
	os.WriteFile(v.envPath(sv, "DB_PORT"), []byte("stale"), 0o600)

	if err := v.RenameEnv("dev", "PORT", "DB_PORT"); err != nil {
		t.Fatal(err)
	}
	if auth.confirms.Load() != 0 || auth.asks.Load() != 0 {
		t.Fatal("renaming asked the user")
	}
	if _, err := os.Stat(v.envPath(sv, "PORT")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old file: %v", err)
	}
	if err := v.RenameEnv("dev", "DB_PORT", "TOKEN"); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("rename onto TOKEN: %v", err)
	}
	if err := v.RenameEnv("dev", "DB_PORT", "1X"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("rename to 1X: %v", err)
	}
	if err := v.RenameEnv("dev", "MISSING", "OTHER"); err == nil {
		t.Fatal("renamed a missing env")
	}

	v2, _ := Open(dir, &fakeKeychain{items: map[string]string{}}, &fakeAuth{})
	vt2, _ := v2.Vault("dev")
	if len(vt2.Envs) != 2 || vt2.Envs[0].Key != "DB_PORT" || vt2.Envs[0].Sensitive || !vt2.Envs[0].UpdatedAt.Equal(vt.Envs[0].UpdatedAt) {
		t.Fatalf("reopened: %+v", vt2.Envs)
	}
	secrets, err := v.Resolve(context.Background(), "dev", "test")
	if err != nil || secrets[0].Key != "DB_PORT" || string(secrets[0].Value) != "5432" || string(secrets[1].Value) != "secret" {
		t.Fatalf("got %+v, %v", secrets, err)
	}
}

func TestValidation(t *testing.T) {
	v, _ := Open(t.TempDir(), &fakeKeychain{items: map[string]string{}}, &fakeAuth{})
	for _, name := range []string{"", "Upper", "../x", "-x", "a b"} {
		if _, err := v.Create(name, []byte("pw"), false, Policy{Mode: Every}); !errors.Is(err, ErrInvalidName) {
			t.Errorf("name %q: %v", name, err)
		}
	}
	v.Create("dev", []byte("pw"), false, Policy{Mode: Every})
	for _, key := range []string{"", "1A", "A-B", "../X"} {
		if err := v.SetEnv("dev", key, []byte("x")); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("key %q: %v", key, err)
		}
	}
}

func TestImport(t *testing.T) {
	v, _ := Open(t.TempDir(), &fakeKeychain{items: map[string]string{}}, &fakeAuth{})
	v.Create("dev", []byte("pw"), true, Policy{Mode: Every})
	values, err := v.Import("dev", []byte("# comment\nexport TOKEN=\"sk live\"\nURL=postgres://u:p@h/db\n"))
	if err != nil || len(values) != 2 || values["TOKEN"] != "sk live" || values["URL"] != "postgres://u:p@h/db" {
		t.Fatalf("got %v, %v", values, err)
	}
	secrets, _ := v.Resolve(context.Background(), "dev", "test")
	if string(secrets[0].Value) != "sk live" || string(secrets[1].Value) != "postgres://u:p@h/db" {
		t.Fatalf("got %+v", secrets)
	}
	if _, err := v.Import("dev", []byte("GOOD=1\nBAD-KEY=2\n")); err == nil {
		t.Fatal("imported an invalid key")
	}
	if vault, _ := v.Vault("dev"); len(vault.Envs) != 2 {
		t.Fatalf("a failed import set values: %+v", vault.Envs)
	}
}

func TestToggleKeychainFailingToSaveLeavesBothAsTheyWere(t *testing.T) {
	dir := t.TempDir()
	kc := &fakeKeychain{items: map[string]string{}}
	v, _ := Open(dir, kc, &fakeAuth{pass: "pw"})
	v.Create("on", []byte("pw"), true, Policy{Mode: Every})
	v.Create("off", []byte("pw"), false, Policy{Mode: Every})
	account, _ := kc.only(t)
	// meta.json can no longer be replaced.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		os.Chmod(filepath.Join(dir, e.Name()), 0o500)
		defer os.Chmod(filepath.Join(dir, e.Name()), 0o700)
	}

	if err := v.SetKeychain(context.Background(), "on", false); err == nil {
		t.Fatal("turning off saved")
	}
	if vault, _ := v.Vault("on"); !vault.Keychain {
		t.Fatal("meta says off")
	}
	if a, _ := kc.only(t); a != account {
		t.Fatal("keychain entry gone")
	}

	if err := v.SetKeychain(context.Background(), "off", true); err == nil {
		t.Fatal("turning on saved")
	}
	if vault, _ := v.Vault("off"); vault.Keychain {
		t.Fatal("meta says on")
	}
	if a, _ := kc.only(t); a != account {
		t.Fatal("keychain entry left behind")
	}
}

// An unlock waiting for the user, whose Keychain entry is missing, would
// store the passphrase it is given; what removes the entry meanwhile waits
// for it, so that the entry stays removed.
func TestKeychainEntryStaysRemovedPastAnUnlockUnderWay(t *testing.T) {
	for name, remove := range map[string]func(v *Store) error{
		"turned off": func(v *Store) error { return v.SetKeychain(context.Background(), "dev", false) },
		"deleted":    func(v *Store) error { return v.Delete(context.Background(), "dev") },
	} {
		kc := &fakeKeychain{items: map[string]string{}}
		auth := &fakeAuth{pass: "pw", hold: make(chan struct{})}
		v, _ := Open(t.TempDir(), kc, auth)
		v.Create("dev", []byte("pw"), true, Policy{Mode: Every})
		account, _ := kc.only(t)
		delete(kc.items, account)

		unlocked := make(chan error)
		go func() {
			_, err := v.Resolve(context.Background(), "dev", "test")
			unlocked <- err
		}()
		for auth.confirms.Load() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		removed := make(chan error)
		go func() { removed <- remove(v) }()
		select {
		case err := <-removed:
			t.Fatalf("%s: removed while an unlock was under way: %v", name, err)
		case <-time.After(100 * time.Millisecond):
		}
		close(auth.hold)
		if err := <-unlocked; err != nil {
			t.Fatalf("%s: unlock: %v", name, err)
		}
		if err := <-removed; err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(kc.items) != 0 {
			t.Fatalf("%s: keychain entry stored again", name)
		}
	}
}

func TestDotenvExample(t *testing.T) {
	got := string(DotenvExample([]Env{{Key: "PORT"}, {Key: "TOKEN", Sensitive: true}}))
	if got != "PORT=\nTOKEN=\n" {
		t.Fatalf("got %q", got)
	}
}

func TestDotenvReadsBackAsItWas(t *testing.T) {
	v, _ := Open(t.TempDir(), &fakeKeychain{items: map[string]string{}}, &fakeAuth{})
	v.Create("dev", []byte("pw"), true, Policy{Mode: Every})
	want := map[string]string{
		"PIN":    "0123",
		"DOLLAR": "pa$$word ${HOME} $HOME",
		"QUOTES": `say "hi" and 'bye'`,
		"BS":     `back\slash \n literal`,
		"PEM":    "-----BEGIN KEY-----\r\nMIIB\n-----END KEY-----\n",
		"HASH":   "a # not a comment",
		"SPACE":  "  padded  ",
		"EMPTY":  "",
		"UNI":    "密码✓",
	}
	var secrets []Secret
	for k, val := range want {
		secrets = append(secrets, Secret{Key: k, Value: []byte(val)})
	}
	if _, err := v.Import("dev", Dotenv(secrets)); err != nil {
		t.Fatal(err)
	}
	got, _ := v.Resolve(context.Background(), "dev", "test")
	if len(got) != len(want) {
		t.Fatalf("got %d envs", len(got))
	}
	for _, s := range got {
		if string(s.Value) != want[s.Key] {
			t.Errorf("%s: %q, want %q", s.Key, s.Value, want[s.Key])
		}
	}
}

func TestDeniedErrorSaysWhereAndWhy(t *testing.T) {
	for _, tt := range []struct {
		err  *DeniedError
		want string
	}{
		{&DeniedError{}, "authorization denied"},
		{&DeniedError{By: "Telegram"}, "authorization denied in Telegram"},
		{&DeniedError{By: "Telegram", Reason: "use staging"}, "authorization denied in Telegram: use staging"},
	} {
		if got := tt.err.Error(); got != tt.want {
			t.Errorf("Error() = %q, want %q", got, tt.want)
		}
		if !errors.Is(fmt.Errorf("wrapped: %w", tt.err), ErrDenied) {
			t.Errorf("%v is not ErrDenied", tt.err)
		}
	}
}

func TestRemoteOnlyForCommandsWithTheKeychain(t *testing.T) {
	dir := t.TempDir()
	auth := &fakeAuth{pass: "pw"}
	v, err := Open(dir, &fakeKeychain{items: map[string]string{}}, auth)
	if err != nil {
		t.Fatal(err)
	}
	v.Create("dev", []byte("pw"), true, Policy{Mode: Every})
	v.Create("plain", []byte("pw"), false, Policy{Mode: Every})
	last := func() Prompt {
		t.Helper()
		auth.mu.Lock()
		defer auth.mu.Unlock()
		if len(auth.prompts) == 0 {
			t.Fatal("not asked")
		}
		p := auth.prompts[len(auth.prompts)-1]
		auth.prompts = nil
		return p
	}

	v.ResolveRemote(context.Background(), "dev", "run make", [2]int{4, 8})
	if p := last(); p.Remote || p.Vault != "dev" || p.Reason != "run make" || p.Command != [2]int{4, 8} {
		t.Fatalf("vault not allowing it: asked %+v", p)
	}
	if err := v.SetRemote("dev", true); err != nil {
		t.Fatal(err)
	}
	if vt, _ := v.Vault("dev"); !vt.Remote {
		t.Fatal("Remote not reported")
	}
	v.ResolveRemote(context.Background(), "dev", "run make", [2]int{4, 8})
	if p := last(); !p.Remote {
		t.Fatalf("command: asked %+v", p)
	}
	v.Resolve(context.Background(), "dev", "show the values")
	if p := last(); p.Remote {
		t.Fatalf("the user in the app: asked %+v", p)
	}
	v.ChangePassphrase(context.Background(), "dev", []byte("pw"))
	if p := last(); p.Remote {
		t.Fatalf("changing the passphrase: asked %+v", p)
	}

	// Without the Keychain, the passphrase is asked for at the Mac.
	v.SetRemote("plain", true)
	asks := auth.asks.Load()
	if _, err := v.ResolveRemote(context.Background(), "plain", "run make", [2]int{4, 8}); err != nil {
		t.Fatal(err)
	}
	if auth.asks.Load() != asks+1 || len(auth.prompts) != 0 {
		t.Fatal("without the Keychain, not asked for the passphrase alone")
	}

	v2, err := Open(dir, &fakeKeychain{items: map[string]string{}}, auth)
	if err != nil {
		t.Fatal(err)
	}
	if vt, _ := v2.Vault("dev"); !vt.Remote {
		t.Fatal("Remote not kept")
	}
}

func TestRemoteLeftOutOfTheMetaWhileOff(t *testing.T) {
	dir := t.TempDir()
	v, _ := Open(dir, &fakeKeychain{items: map[string]string{}}, &fakeAuth{})
	v.Create("dev", []byte("pw"), true, Policy{Mode: Every})
	v.SetRemote("dev", true)
	v.SetRemote("dev", false)
	metas, _ := filepath.Glob(filepath.Join(dir, "*", "meta.json"))
	if len(metas) != 1 {
		t.Fatalf("%d metas", len(metas))
	}
	data, _ := os.ReadFile(metas[0])
	if strings.Contains(string(data), "remote") {
		t.Fatalf("meta has remote while off:\n%s", data)
	}
}

// A disabled env is kept and shown in the app, but commands go without it,
// across a reopen, until it is enabled again; while masked, it is handed
// to them still, to mask, marked disabled.
func TestDisabledEnv(t *testing.T) {
	dir := t.TempDir()
	kc := &fakeKeychain{items: map[string]string{}}
	v, err := Open(dir, kc, &fakeAuth{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Create("dev", []byte("pw"), true, Policy{Mode: Every}); err != nil {
		t.Fatal(err)
	}
	v.SetEnv("dev", "TOKEN", []byte("tok"))
	v.SetEnv("dev", "PORT", []byte("5432"))
	if err := v.SetDisabled("dev", "TOKEN", true); err != nil {
		t.Fatal(err)
	}
	if err := v.SetDisabled("dev", "MISSING", true); err == nil {
		t.Fatal("disabled an env the vault lacks")
	}
	v, err = Open(dir, kc, &fakeAuth{})
	if err != nil {
		t.Fatal(err)
	}
	keys := func(secrets []Secret) (out []string) {
		for _, s := range secrets {
			out = append(out, s.Key)
		}
		return out
	}
	vt, _ := v.Vault("dev")
	if len(vt.Envs) != 2 || vt.Envs[0].Disabled || !vt.Envs[1].Disabled {
		t.Fatalf("envs %+v", vt.Envs)
	}
	secrets, err := v.ResolveRemote(context.Background(), "dev", "run make", [2]int{4, 8})
	if err != nil || fmt.Sprint(keys(secrets)) != "[PORT TOKEN]" || secrets[0].Disabled || !secrets[1].Disabled {
		t.Fatalf("command got %+v, %v", secrets, err)
	}
	v.SetSensitive("dev", "TOKEN", false)
	secrets, err = v.ResolveRemote(context.Background(), "dev", "run make", [2]int{4, 8})
	if err != nil || fmt.Sprint(keys(secrets)) != "[PORT]" {
		t.Fatalf("command got %v unmasked, %v", keys(secrets), err)
	}
	secrets, err = v.Resolve(context.Background(), "dev", "show")
	if err != nil || fmt.Sprint(keys(secrets)) != "[PORT TOKEN]" {
		t.Fatalf("app got %v, %v", keys(secrets), err)
	}
	v.SetDisabled("dev", "TOKEN", false)
	secrets, _ = v.ResolveRemote(context.Background(), "dev", "run make", [2]int{4, 8})
	if fmt.Sprint(keys(secrets)) != "[PORT TOKEN]" {
		t.Fatalf("command got %v once enabled", keys(secrets))
	}
}

func TestEnvFile(t *testing.T) {
	dir := t.TempDir()
	kc := &fakeKeychain{items: map[string]string{}}
	auth := &fakeAuth{}
	v, err := Open(dir, kc, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Create("dev", []byte("pw"), true, Policy{Mode: Every}); err != nil {
		t.Fatal(err)
	}
	v.SetEnv("dev", "API_KEY", []byte("real-secret"))
	v.SetEnv("dev", "TOKEN", []byte("disabled-secret"))
	v.SetDisabled("dev", "TOKEN", true)

	if err := v.SetEnvFile("dev", "relative/.env"); err == nil {
		t.Fatal("accepted relative env file path")
	}

	envPath := filepath.Join(t.TempDir(), "dev.env")
	os.WriteFile(envPath, []byte("PORT=3000\nAPI_KEY=placeholder\nTOKEN=fallback\n"), 0o600)
	if err := v.SetEnvFile("dev", envPath); err != nil {
		t.Fatal(err)
	}

	// Persisted across reopen.
	v, err = Open(dir, kc, auth)
	if err != nil {
		t.Fatal(err)
	}
	if vt, _ := v.Vault("dev"); vt.EnvFile != envPath {
		t.Fatalf("env file %q, want %q", vt.EnvFile, envPath)
	}

	// Resolve (for app pages) returns only the vault's own encrypted envs.
	appSecrets, err := v.Resolve(context.Background(), "dev", "show")
	if err != nil || len(appSecrets) != 2 {
		t.Fatalf("app resolve: %+v, %v", appSecrets, err)
	}

	// ResolveRemote merges .env defaults, letting active vault secrets win
	// while keeping disabled vault secrets for masking.
	cmdSecrets, err := v.ResolveRemote(context.Background(), "dev", "run make", [2]int{4, 8})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range cmdSecrets {
		got = append(got, fmt.Sprintf("%s=%s(sens=%v,dis=%v,def=%v)", s.Key, s.Value, s.Sensitive, s.Disabled, s.Default))
	}
	want := strings.Join([]string{
		"API_KEY=real-secret(sens=true,dis=false,def=false)",
		"TOKEN=disabled-secret(sens=true,dis=true,def=false)",
		"PORT=3000(sens=false,dis=false,def=true)",
		"TOKEN=fallback(sens=false,dis=false,def=true)",
	}, "\n")
	if strings.Join(got, "\n") != want {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), want)
	}

	// Missing env file fails before asking the user to authorize.
	os.Remove(envPath)
	asksBefore := auth.confirms.Load()
	if _, err := v.ResolveRemote(context.Background(), "dev", "run make", [2]int{4, 8}); err == nil {
		t.Fatal("resolved with missing env file")
	}
	if auth.confirms.Load() != asksBefore {
		t.Fatalf("asked user %d times despite missing env file", auth.confirms.Load()-asksBefore)
	}

	// Trailing spaces in filenames are preserved verbatim, and ReplaceEnvFile
	// only updates when the expected path matches.
	spacedPath := filepath.Join(t.TempDir(), "dev.env ")
	os.WriteFile(spacedPath, []byte("PORT=3000\n"), 0o600)
	if err := v.SetEnvFile("dev", spacedPath); err != nil {
		t.Fatal(err)
	}
	if vt, _ := v.Vault("dev"); vt.EnvFile != spacedPath {
		t.Fatalf("spaced env file %q, want %q", vt.EnvFile, spacedPath)
	}
	if changed, err := v.ReplaceEnvFile("dev", envPath, ""); err != nil || changed {
		t.Fatalf("ReplaceEnvFile with wrong expected: changed=%v err=%v", changed, err)
	}
	if changed, err := v.ReplaceEnvFile("dev", spacedPath, ""); err != nil || !changed {
		t.Fatalf("ReplaceEnvFile with matching expected: changed=%v err=%v", changed, err)
	}

	// Clearing env_file omits it from meta.json.
	if err := v.SetEnvFile("dev", ""); err != nil {
		t.Fatal(err)
	}
	metas, _ := filepath.Glob(filepath.Join(dir, "*", "meta.json"))
	data, _ := os.ReadFile(metas[0])
	if strings.Contains(string(data), "env_file") {
		t.Fatalf("meta has env_file after clearing:\n%s", data)
	}
}

func TestParseAndStripDotenv(t *testing.T) {
	raw := strings.Join([]string{
		"# Project config",
		"PORT=3000",
		"LANGFUSE_HOST=https://cloud.langfuse.com",
		"",
		"# Secrets",
		"OPENAI_API_KEY=sk-123",
		`export DATABASE_URL="postgres://u:p@localhost:5432/db"`,
		"PRIVATE_KEY=\"-----BEGIN KEY-----",
		"line2 with \\\"quote\\\"",
		"-----END KEY-----\"",
		"SINGLE='multi",
		"line'",
		"LOG_LEVEL=debug",
		"",
	}, "\n")

	entries, err := ParseDotenv([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, e := range entries {
		keys = append(keys, e.Key)
	}
	if got := strings.Join(keys, ","); got != "PORT,LANGFUSE_HOST,OPENAI_API_KEY,DATABASE_URL,PRIVATE_KEY,SINGLE,LOG_LEVEL" {
		t.Fatalf("order %q", got)
	}

	var likely []string
	for _, e := range entries {
		if LikelySecret(e.Key, e.Value) {
			likely = append(likely, e.Key)
		}
	}
	if got := strings.Join(likely, ","); got != "OPENAI_API_KEY,DATABASE_URL,PRIVATE_KEY" {
		t.Fatalf("likely secrets %q", got)
	}

	stripped, err := StripDotenvKeys([]byte(raw), map[string]bool{
		"OPENAI_API_KEY": true,
		"DATABASE_URL":   true,
		"PRIVATE_KEY":    true,
		"SINGLE":         true,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"# Project config",
		"PORT=3000",
		"LANGFUSE_HOST=https://cloud.langfuse.com",
		"",
		"# Secrets",
		"LOG_LEVEL=debug",
		"",
	}, "\n")
	if string(stripped) != want {
		t.Fatalf("stripped:\n%q\nwant:\n%q", stripped, want)
	}

	// Single-quoted multiline value with an escaped quote strips cleanly.
	singleEsc := "PORT=3000\nSECRET='line1\\'\nline2'\nLOG=info\n"
	gotSingle, err := StripDotenvKeys([]byte(singleEsc), map[string]bool{"SECRET": true})
	if err != nil || string(gotSingle) != "PORT=3000\nLOG=info\n" {
		t.Fatalf("single escaped strip: %q, %v", gotSingle, err)
	}

	// Double-backslash before a quote: godotenv v1.5.1 checks only the single
	// byte before the quote and absorbs the second line into TOKEN. Stripping
	// TOKEN must drop both lines so no secret tail remains as a comment.
	doubleSlash := "TOKEN=\"abc\\\\\"\n# secret-tail\"\nPORT=1\n"
	gotDouble, err := StripDotenvKeys([]byte(doubleSlash), map[string]bool{"TOKEN": true})
	if err != nil || string(gotDouble) != "PORT=1\n" {
		t.Fatalf("double backslash strip: %q, %v", gotDouble, err)
	}

	// Shared line (A="x" B=y) refuses to strip so B is not silently dropped.
	if _, err := StripDotenvKeys([]byte("A=\"x\" B=y\n"), map[string]bool{"A": true}); !errors.Is(err, ErrCannotStrip) {
		t.Fatalf("shared line: got %v, want ErrCannotStrip", err)
	}

	// Multiline second assignment starting after a closing quote on the same
	// line must refuse to strip rather than leaving the second line as a comment.
	trailingMulti := "SECRET=\"x\" TOKEN=\"head\n# secret-tail\"\nPORT=1\n"
	if _, err := StripDotenvKeys([]byte(trailingMulti), map[string]bool{"SECRET": true, "TOKEN": true}); !errors.Is(err, ErrCannotStrip) {
		t.Fatalf("trailing multiline assignment: got %v, want ErrCannotStrip", err)
	}

	// Variable expansion depending on a removed key refuses to strip so the
	// remaining entry does not silently expand to empty on next load.
	if _, err := StripDotenvKeys([]byte("TOKEN=abc\nHEADER=\"Bearer ${TOKEN}\"\n"), map[string]bool{"TOKEN": true}); !errors.Is(err, ErrCannotStrip) {
		t.Fatalf("expansion dependency: got %v, want ErrCannotStrip", err)
	}
}

// Parse errors from .env files never echo raw file contents (which could
// contain secrets).
func TestDotenvErrorsNeverLeakContent(t *testing.T) {
	badPath := filepath.Join(t.TempDir(), "bad.env")
	os.WriteFile(badPath, []byte("API_KEY=\"SUPER_SECRET_VALUE_999\n"), 0o600)
	_, err := ReadEnvFile(badPath)
	if !errors.Is(err, ErrInvalidDotenv) || strings.Contains(err.Error(), "SUPER_SECRET_VALUE_999") {
		t.Fatalf("unterminated quote error leaked or wrong: %v", err)
	}
	if _, err := ParseDotenv([]byte("BAD!KEY=SUPER_SECRET_VALUE_999\n")); err == nil || strings.Contains(err.Error(), "SUPER_SECRET_VALUE_999") {
		t.Fatalf("invalid key error leaked or nil: %v", err)
	}
}
