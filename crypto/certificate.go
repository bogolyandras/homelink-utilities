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
	"net"
	"slices"
	"time"

	"homelink-utilities/config"
)

const Certificate = "CERTIFICATE"

const defaultValidityDays = 365

// extKeyUsageByName maps the extended_key_usages config values onto their
// x509.ExtKeyUsage constants.
var extKeyUsageByName = map[string]x509.ExtKeyUsage{
	"server_auth":      x509.ExtKeyUsageServerAuth,
	"client_auth":      x509.ExtKeyUsageClientAuth,
	"code_signing":     x509.ExtKeyUsageCodeSigning,
	"email_protection": x509.ExtKeyUsageEmailProtection,
	"time_stamping":    x509.ExtKeyUsageTimeStamping,
	"ocsp_signing":     x509.ExtKeyUsageOCSPSigning,
}

const supportedExtKeyUsageNames = "server_auth, client_auth, code_signing, email_protection, time_stamping, ocsp_signing"

// serialNumberLimit bounds generated certificate serial numbers to 128 bits
// of randomness — comfortably above the 64-bit minimum required by the
// CA/Browser Forum Baseline Requirements, and well within X.509's 20-octet
// serial number limit.
var serialNumberLimit = new(big.Int).Lsh(big.NewInt(1), 128)

// generateSerialNumber returns a random positive certificate serial number.
// Each call is independent, so it's safe to use across every certificate
// this package issues without risking (issuer, serial) collisions between
// siblings signed by the same CA.
func generateSerialNumber() (*big.Int, error) {
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, fmt.Errorf("failed to generate certificate serial number: %w", err)
	}
	return serialNumber, nil
}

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

// newCertificateTemplate builds the base x509 template for identity's
// certificate, taking its Organization/Country from subject, whether
// self-signed or CA-signed.
func newCertificateTemplate(identity config.IdentitiesConfig, subject config.SubjectConfig) (*x509.Certificate, error) {
	subjectName := pkix.Name{
		CommonName:         identity.CommonName,
		SerialNumber:       subject.SerialNumber,
		Organization:       singleValue(subject.Organization),
		OrganizationalUnit: singleValue(subject.OrganizationalUnit),
		Country:            singleValue(subject.Country),
		Province:           singleValue(subject.Province),
		Locality:           singleValue(subject.Locality),
		StreetAddress:      singleValue(subject.StreetAddress),
		PostalCode:         singleValue(subject.PostalCode),
	}

	ipAddresses, err := parseIPAddresses(identity.IPAddresses)
	if err != nil {
		return nil, err
	}

	serialNumber, err := generateSerialNumber()
	if err != nil {
		return nil, err
	}

	validityDays := identity.ValidityDays
	if validityDays == 0 {
		validityDays = defaultValidityDays
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      subjectName,
		// modern TLS clients validate against SANs, not the Subject CN, so
		// the common name is also added to the SAN list if not already there.
		DNSNames:              dnsNamesWithCommonName(identity.CommonName, identity.SubjectAlternativeNames),
		IPAddresses:           ipAddresses,
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Duration(validityDays) * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  identity.IsCA,
	}

	if identity.IsCA {
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		if identity.MaxPathLen != nil {
			template.MaxPathLen = *identity.MaxPathLen
			template.MaxPathLenZero = *identity.MaxPathLen == 0
		}
	} else {
		template.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	}

	// A non-CA identity defaults to server_auth (the prior hardcoded
	// behavior) if it doesn't specify its own EKUs. A CA identity defaults
	// to none set at all — an unrestricted CA, the normal case.
	extendedKeyUsages := identity.ExtendedKeyUsages
	if len(extendedKeyUsages) == 0 && !identity.IsCA {
		extendedKeyUsages = []string{"server_auth"}
	}
	if len(extendedKeyUsages) > 0 {
		extKeyUsage, err := parseExtKeyUsages(extendedKeyUsages)
		if err != nil {
			return nil, err
		}
		template.ExtKeyUsage = extKeyUsage
	}

	return template, nil
}

// parseIPAddresses parses each entry in addrs as an IP address for use as an
// x509.Certificate IP SAN.
func parseIPAddresses(addrs []string) ([]net.IP, error) {
	if len(addrs) == 0 {
		return nil, nil
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil {
			return nil, fmt.Errorf("invalid ip_addresses entry %q: not a valid IP address", addr)
		}
		ips = append(ips, ip)
	}
	return ips, nil
}

// parseExtKeyUsages resolves each name against extKeyUsageByName.
func parseExtKeyUsages(names []string) ([]x509.ExtKeyUsage, error) {
	usages := make([]x509.ExtKeyUsage, 0, len(names))
	for _, name := range names {
		usage, ok := extKeyUsageByName[name]
		if !ok {
			return nil, fmt.Errorf("invalid extended_key_usages entry %q: supported values are %s", name, supportedExtKeyUsageNames)
		}
		usages = append(usages, usage)
	}
	return usages, nil
}

// singleValue wraps s in a single-element slice, or returns nil if s is
// empty — pkix.Name's DN attributes (Organization, Country, etc.) are
// multi-valued, but this package only ever sources one value per attribute
// from config.
func singleValue(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// dnsNamesWithCommonName returns dnsNames with commonName included as the
// first entry, unless it's empty or already present.
func dnsNamesWithCommonName(commonName string, dnsNames []string) []string {
	if commonName == "" || slices.Contains(dnsNames, commonName) {
		return dnsNames
	}
	return append([]string{commonName}, dnsNames...)
}

// CreateSignedCertificate creates a certificate for privateKey's public key,
// described by identity and subject, signed by signerKey. If signerCert is
// nil, the certificate is self-signed (privateKey and signerKey are then
// expected to be the same key). Otherwise signerCert is used as the
// parent/issuer, e.g. a CA certificate whose private key is signerKey.
func CreateSignedCertificate(privateKey *ecdsa.PrivateKey, signerCert *x509.Certificate, signerKey *ecdsa.PrivateKey, identity config.IdentitiesConfig, subject config.SubjectConfig) (*x509.Certificate, error) {
	template, err := newCertificateTemplate(identity, subject)
	if err != nil {
		return nil, err
	}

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

// CreateCertificateSigningRequest builds a DER-encoded PKCS#10 CSR for
// privateKey's public key, carrying identity's CommonName/SANs/IP
// addresses — for requesting a certificate from an external CA (e.g. an
// ACME server's FinalizeOrder), as opposed to CreateSignedCertificate,
// which issues one directly against this tool's own CA.
func CreateCertificateSigningRequest(privateKey *ecdsa.PrivateKey, identity config.IdentitiesConfig) ([]byte, error) {
	ipAddresses, err := parseIPAddresses(identity.IPAddresses)
	if err != nil {
		return nil, err
	}

	template := &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: identity.CommonName},
		DNSNames:    dnsNamesWithCommonName(identity.CommonName, identity.SubjectAlternativeNames),
		IPAddresses: ipAddresses,
	}

	csr, err := x509.CreateCertificateRequest(rand.Reader, template, privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate signing request: %w", err)
	}

	return csr, nil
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
