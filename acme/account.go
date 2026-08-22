package acme

import (
	"crypto/ecdsa"
	"fmt"

	"homelink-utilities/crypto"
	"homelink-utilities/storage"
)

// LoadOrCreateAccount loads a persisted ACME account (its private key and
// registered account URL) from store, or creates and registers a new one if
// none exists yet — the same load-or-generate shape as provision.go's
// createOrRetrievePrivateKey for identity keys. Callers should load an
// account once (e.g. at startup) and reuse the returned *Account across
// every ObtainCertificate call, rather than generating a key and calling
// client.RegisterAccount on every run.
//
// An ACME account is not scoped to a domain — one account can request
// certificates for any number of different domains, so there is exactly
// one account to load per CA/environment, not one per certificate or
// domain. Different domains ordered from the same Client should share the
// same *Account.
//
// keyPath is a base path (no extension) under store; it's used to persist
// the account key (`<keyPath>.pem`) and its account URL
// (`<keyPath>.account_url`). An account *is* scoped to one CA/environment
// — Let's Encrypt staging, Let's Encrypt production, and ZeroSSL each need
// their own registration even reusing the same key — so use a distinct
// keyPath per Client/DirectoryURL. The main package requires this to be
// configured explicitly per ACME provider in config.toml
// (config.AcmeProviderConfig.AccountPath) rather than defaulting to one,
// since silently reusing/guessing a path risks two providers colliding on
// the same account state.
func LoadOrCreateAccount(store storage.Storage, keyPath string, client Client) (*Account, error) {
	pemFile := keyPath + ".pem"
	urlFile := keyPath + ".account_url"

	key, err := loadOrCreateAccountKey(store, pemFile)
	if err != nil {
		return nil, err
	}
	account := &Account{PrivateKey: key}

	urlExists, err := store.Exists(urlFile)
	if err != nil {
		return nil, fmt.Errorf("check account url %q: %w", urlFile, err)
	}
	if urlExists {
		data, err := store.ReadFile(urlFile)
		if err != nil {
			return nil, fmt.Errorf("read account url %q: %w", urlFile, err)
		}
		account.URL = string(data)
		return account, nil
	}

	// No persisted URL: either this key was just generated, or its pem
	// existed but registration was interrupted before the url file was
	// written last time. Either way, RegisterAccount is safe to call — the
	// server returns the same existing account for an already-known key
	// (RFC 8555 §7.3.1) rather than erroring or creating a duplicate.
	if err := client.RegisterAccount(account); err != nil {
		return nil, fmt.Errorf("register account: %w", err)
	}
	if err := store.WriteFile(urlFile, []byte(account.URL)); err != nil {
		return nil, fmt.Errorf("write account url %q: %w", urlFile, err)
	}

	return account, nil
}

func loadOrCreateAccountKey(store storage.Storage, pemFile string) (*ecdsa.PrivateKey, error) {
	exists, err := store.Exists(pemFile)
	if err != nil {
		return nil, fmt.Errorf("check account key %q: %w", pemFile, err)
	}

	if exists {
		data, err := store.ReadFile(pemFile)
		if err != nil {
			return nil, fmt.Errorf("read account key %q: %w", pemFile, err)
		}
		key, err := crypto.ParseExistingPrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("parse account key %q: %w", pemFile, err)
		}
		return key, nil
	}

	key, err := crypto.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("generate account key: %w", err)
	}
	keyBytes, err := crypto.ConvertPrivateKeyToBytes(key)
	if err != nil {
		return nil, fmt.Errorf("encode account key: %w", err)
	}
	if err := store.WriteFile(pemFile, keyBytes); err != nil {
		return nil, fmt.Errorf("write account key %q: %w", pemFile, err)
	}

	return key, nil
}
