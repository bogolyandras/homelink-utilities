package acme

import (
	"bytes"
	"crypto/ecdsa"
	"errors"
	"testing"

	"homelink-utilities/crypto"
)

// keyBytes encodes key to PEM for equality comparison, since ecdsa.PrivateKey
// isn't directly comparable and its raw fields are deprecated for direct use.
func keyBytes(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	data, err := crypto.ConvertPrivateKeyToBytes(key)
	if err != nil {
		t.Fatalf("encode key: %v", err)
	}
	return data
}

// memoryStorage is a minimal in-memory storage.Storage fake, mirroring the
// one in the main package's storage_fakes_test.go.
type memoryStorage struct {
	files map[string][]byte
}

func newMemoryStorage() *memoryStorage {
	return &memoryStorage{files: make(map[string][]byte)}
}

func (m *memoryStorage) ReadFile(path string) ([]byte, error) {
	data, ok := m.files[path]
	if !ok {
		return nil, errors.New("file not found: " + path)
	}
	return data, nil
}

func (m *memoryStorage) WriteFile(path string, data []byte) error {
	m.files[path] = data
	return nil
}

func (m *memoryStorage) Exists(path string) (bool, error) {
	_, ok := m.files[path]
	return ok, nil
}

// registerCountingClient is a fake Client that only implements
// RegisterAccount (the only method LoadOrCreateAccount calls), counting how
// many times it was invoked so tests can assert it's skipped once an
// account is persisted.
type registerCountingClient struct {
	calls int
	url   string
}

func (c *registerCountingClient) RegisterAccount(account *Account) error {
	c.calls++
	account.URL = c.url
	return nil
}
func (c *registerCountingClient) NewOrder(*Account, []string) (*Order, error) { panic("unused") }
func (c *registerCountingClient) GetAuthorization(*Account, string) (*Authorization, error) {
	panic("unused")
}
func (c *registerCountingClient) AcceptChallenge(*Account, *Challenge) error { panic("unused") }
func (c *registerCountingClient) WaitAuthorizationValid(*Account, string) (*Authorization, error) {
	panic("unused")
}
func (c *registerCountingClient) FinalizeOrder(*Account, *Order, []byte) error { panic("unused") }
func (c *registerCountingClient) DownloadCertificate(*Account, *Order) ([]byte, error) {
	panic("unused")
}

var _ Client = (*registerCountingClient)(nil)

func TestLoadOrCreateAccountRegistersOnce(t *testing.T) {
	store := newMemoryStorage()
	client := &registerCountingClient{url: "https://example.test/acme/acct/1"}

	account, err := LoadOrCreateAccount(store, "acme/account", client)
	if err != nil {
		t.Fatalf("LoadOrCreateAccount: %v", err)
	}
	if account.URL != client.url {
		t.Errorf("account.URL = %q, want %q", account.URL, client.url)
	}
	if client.calls != 1 {
		t.Fatalf("RegisterAccount called %d times, want 1", client.calls)
	}
	if _, ok := store.files["acme/account.pem"]; !ok {
		t.Error("account key was not persisted to acme/account.pem")
	}
	if got := string(store.files["acme/account.account_url"]); got != client.url {
		t.Errorf("persisted account url = %q, want %q", got, client.url)
	}

	// A second load, against the same storage, must reuse the persisted key
	// and URL rather than registering a new account.
	again, err := LoadOrCreateAccount(store, "acme/account", client)
	if err != nil {
		t.Fatalf("LoadOrCreateAccount (second load): %v", err)
	}
	if client.calls != 1 {
		t.Errorf("RegisterAccount called %d times after second load, want still 1 (no re-registration)", client.calls)
	}
	if again.URL != account.URL {
		t.Errorf("second load's account.URL = %q, want %q", again.URL, account.URL)
	}
	if !bytes.Equal(keyBytes(t, again.PrivateKey), keyBytes(t, account.PrivateKey)) {
		t.Error("second load produced a different private key than the first")
	}
}

func TestLoadOrCreateAccountRecoversMissingURL(t *testing.T) {
	store := newMemoryStorage()
	client := &registerCountingClient{url: "https://example.test/acme/acct/1"}

	// Simulate a key that was persisted but whose registration was
	// interrupted before the url file got written.
	first, err := LoadOrCreateAccount(store, "acme/account", client)
	if err != nil {
		t.Fatalf("LoadOrCreateAccount: %v", err)
	}
	delete(store.files, "acme/account.account_url")

	recovered, err := LoadOrCreateAccount(store, "acme/account", client)
	if err != nil {
		t.Fatalf("LoadOrCreateAccount (recovery): %v", err)
	}
	if client.calls != 2 {
		t.Fatalf("RegisterAccount called %d times, want 2 (initial + recovery)", client.calls)
	}
	if !bytes.Equal(keyBytes(t, recovered.PrivateKey), keyBytes(t, first.PrivateKey)) {
		t.Error("recovery generated a different private key instead of reusing the persisted one")
	}
	if _, ok := store.files["acme/account.account_url"]; !ok {
		t.Error("recovery did not re-persist the account url")
	}
}
