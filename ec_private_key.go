package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
)

const EcPrivateKey = "EC PRIVATE KEY"

func readOrGeneratePrivateKey(keyPath string) (*ecdsa.PrivateKey, error) {
	key, err := readOrGenerateAndWriteFile(
		keyPath,
		parseExistingPrivateKey,
		generatePrivateKey,
		convertPrivateKeyToBytes,
	)
	if err != nil {
		return nil, err
	}

	return key, nil
}

func parseExistingPrivateKey(pemData []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemData)

	if block == nil || block.Type != EcPrivateKey {
		return nil, fmt.Errorf("failed to decode PEM block containing private key")
	}

	privateKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)

	}

	return privateKey, nil
}

func generatePrivateKey() (*ecdsa.PrivateKey, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %w", err)
	}
	return privateKey, nil
}

func convertPrivateKeyToBytes(privateKey *ecdsa.PrivateKey) ([]byte, error) {
	// Marshal the private key to DER format
	privateKeyBytes, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %w", err)
	}

	// Encode to PEM format
	privateKeyPEM := &pem.Block{
		Type:  EcPrivateKey,
		Bytes: privateKeyBytes,
	}

	return pem.EncodeToMemory(privateKeyPEM), nil
}
