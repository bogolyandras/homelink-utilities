package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"
	"homelink-utilities/crypto"
	"homelink-utilities/storage"
	"log"
	"os"

	"homelink-utilities/config"
	"homelink-utilities/topsort"

	"github.com/pelletier/go-toml/v2"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	cfg := must(readConfig())
	systemStorage := must(storage.NewFileSystemStorage("."))

	fmt.Printf("Identities read:\n")
	for identityKey, identity := range cfg.Identities {
		fmt.Printf("Identity: Name=%s CN=%s SANs=%v\n",
			identityKey, identity.CommonName, identity.SubjectAlternativeNames)
	}

	orderedIdentities := must(orderIdentities(cfg))

	privateKeyMap := make(map[string]*ecdsa.PrivateKey)
	certificateMap := make(map[string]*x509.Certificate)

	for _, identityKey := range orderedIdentities {
		identity := cfg.Identities[identityKey]

		key, err := createOrRetrievePrivateKey(identityKey, identity, systemStorage)
		if err != nil {
			log.Fatal(err)
		}

		privateKeyMap[identityKey] = key

		certificate, err := createOrRetrieveCertificate(
			identityKey,
			identity,
			systemStorage,
			func(identityKey string) (*ecdsa.PrivateKey, bool) {
				key, ok := privateKeyMap[identityKey]
				return key, ok
			})

		if err != nil {
			log.Fatal(err)
		}

		certificateMap[identityKey] = certificate
	}

	for subject, subjectConfig := range cfg.Subjects {
		fmt.Printf("Subject: %s Org=%s Country=%s\n",
			subject, subjectConfig.Organization, subjectConfig.Country)
	}
}

func readConfig() (*config.Config, error) {
	configFile := "config.toml"

	configFileBytes, err := os.ReadFile(configFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read config %s: %w", configFile, err)
	}

	var cfg config.Config
	if err := toml.Unmarshal(configFileBytes, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config %s: %w", configFile, err)
	}

	if err := ensureNoClashWithOutputDirectories(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", configFile, err)
	}

	return &cfg, nil
}

func ensureNoClashWithOutputDirectories(c *config.Config) error {
	outputDirs := make(map[string]string, len(c.Identities))

	for key, identity := range c.Identities {
		if identity.OutputDir == "" {
			return fmt.Errorf("identity %q has an empty output_dir", key)
		}

		if owner, clash := outputDirs[identity.OutputDir]; clash {
			return fmt.Errorf("identities %q and %q both use output_dir %q", owner, key, identity.OutputDir)
		}
		outputDirs[identity.OutputDir] = key
	}

	return nil
}

func orderIdentities(cfg *config.Config) ([]string, error) {
	orderedIdentities, err := topsort.Sort(
		cfg.Identities,
		func(_ string, id config.IdentitiesConfig) []string {
			if id.SignedBy == "" {
				return nil
			}
			return []string{id.SignedBy}
		},
	)
	if err != nil {
		var cycleErr *topsort.CycleError[string]
		var missingErr *topsort.MissingDependencyError[string]
		switch {
		case errors.As(err, &cycleErr):
			return nil, fmt.Errorf("identity configuration has a cycle: %v", cycleErr.Path)
		case errors.As(err, &missingErr):
			return nil, fmt.Errorf("identity %q is signed by unknown identity %q", missingErr.From, missingErr.Missing)
		default:
			log.Fatal(err)
		}
	}

	return orderedIdentities, nil
}

func createOrRetrievePrivateKey(identityKey string, identity config.IdentitiesConfig, systemStorage storage.Storage) (*ecdsa.PrivateKey, error) {

	fmt.Printf("Starting with identity: Name=%s CN=%s SANs=%v\n",
		identityKey, identity.CommonName, identity.SubjectAlternativeNames)

	pemFile := identity.OutputDir + ".pem"

	exists, err := systemStorage.Exists(pemFile)
	if err != nil {
		log.Fatal(err)
	}

	if exists {
		fmt.Printf("Identity %s already exists, retrieving\n", identityKey)

		file, err := systemStorage.ReadFile(pemFile)
		if err != nil {
			return nil, err
		}

		key, err := crypto.ParseExistingPrivateKey(file)
		if err != nil {
			return nil, err
		}

		return key, nil
	}

	key, err := crypto.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	keyToBytes, err := crypto.ConvertPrivateKeyToBytes(key)
	if err != nil {
		return nil, err
	}
	err = systemStorage.WriteFile(pemFile, keyToBytes)
	if err != nil {
		return nil, err
	}

	return key, nil
}

func createOrRetrieveCertificate(
	identityKey string, identity config.IdentitiesConfig, systemStorage storage.Storage, getPrivateKey func(identityKey string) (*ecdsa.PrivateKey, bool)) (*x509.Certificate, error) {

	certFile := identity.OutputDir + ".crt"

	exists, err := systemStorage.Exists(certFile)
	if err != nil {
		return nil, err
	}
	if exists {
		file, err := systemStorage.ReadFile(certFile)
		if err != nil {
			return nil, err
		}

		certificate, err := crypto.ParseCertificate(file)
		if err != nil {
			return nil, err
		}

		return certificate, nil
	}

	key, ok := getPrivateKey(identityKey)
	if !ok {
		return nil, errors.New("private key not found")
	}

	certificate, err := crypto.CreateSelfSignedCertificate(key)
	if err != nil {
		return nil, err
	}

	certificatePEMBytes, err := crypto.ConvertCertificateToBytes(certificate)
	if err != nil {
		return nil, err
	}

	err = systemStorage.WriteFile(certFile, certificatePEMBytes)
	if err != nil {
		return nil, err
	}

	return certificate, nil
}
