package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"
)

const Certificate = "CERTIFICATE"

func ParseCertificate(contents []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(contents)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block containing certificate")
	}

	if block.Type != Certificate {
		return nil, fmt.Errorf("failed to decode PEM block containing certificate, type is not CERTIFICATE, but: %s", block.Type)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	return cert, nil
}

// newCertificateTemplate builds the base x509 template shared by every
// certificate this package issues, whether self-signed or CA-signed.
func newCertificateTemplate() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Example Organization"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour), // Valid for 1 year
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
}

// CreateSignedCertificate creates a certificate for privateKey's public key,
// signed by signerKey. If signerCert is nil, the certificate is self-signed
// (privateKey and signerKey are then expected to be the same key).
// Otherwise signerCert is used as the parent/issuer, e.g. a CA certificate
// whose private key is signerKey.
func CreateSignedCertificate(privateKey *ecdsa.PrivateKey, signerCert *x509.Certificate, signerKey *ecdsa.PrivateKey) (*x509.Certificate, error) {
	template := newCertificateTemplate()

	parent := signerCert
	if parent == nil {
		parent = template
	}

	certBytes, err := x509.CreateCertificate(rand.Reader, template, parent, &privateKey.PublicKey, signerKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse generated certificate: %w", err)
	}

	return cert, nil
}

// CreateSelfSignedCertificate creates a certificate for privateKey that is
// signed by privateKey itself.
func CreateSelfSignedCertificate(privateKey *ecdsa.PrivateKey) (*x509.Certificate, error) {
	return CreateSignedCertificate(privateKey, nil, privateKey)
}

func ConvertCertificateToBytes(cert *x509.Certificate) ([]byte, error) {
	return pem.EncodeToMemory(&pem.Block{
		Type:  Certificate,
		Bytes: cert.Raw,
	}), nil
}

// EncodeCertificateBundle PEM-encodes certs in order and concatenates them
// into a single bundle, suitable for a chain.crt or fullchain.crt file.
func EncodeCertificateBundle(certs []*x509.Certificate) ([]byte, error) {
	var buf bytes.Buffer
	for _, cert := range certs {
		b, err := ConvertCertificateToBytes(cert)
		if err != nil {
			return nil, err
		}
		buf.Write(b)
	}
	return buf.Bytes(), nil
}
