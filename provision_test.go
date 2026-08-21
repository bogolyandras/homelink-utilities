package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"net"
	"testing"

	"homelink-utilities/config"
	"homelink-utilities/crypto"
)

func TestCreateOrRetrievePrivateKey_GeneratesAndPersists(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf"}

	key, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if key == nil {
		t.Fatal("expected a private key, got nil")
	}
	if _, ok := s.files["leaf.pem"]; !ok {
		t.Error("expected private key to be persisted to leaf.pem")
	}
}

func TestCreateOrRetrievePrivateKey_RetrievesExisting(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf"}

	original, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	retrieved, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error retrieving key: %v", err)
	}

	if !original.Equal(retrieved) {
		t.Error("expected retrieved key to match originally generated key")
	}
}

func TestCreateOrRetrievePrivateKey_ExistsErrorIsReturned(t *testing.T) {
	identity := config.IdentitiesConfig{OutputDir: "leaf"}

	_, err := createOrRetrievePrivateKey("leaf", identity, erroringStorage{})
	if err == nil {
		t.Fatal("expected error to be returned, not fatal, got nil")
	}
}

func TestCreateOrRetrieveCertificate_GeneratesAndPersists(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf"}

	key, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	identities := NewIdentityStore()
	identities.SetMetadata("leaf", identity)
	identities.SetPrivateKey("leaf", key)

	cert, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cert == nil {
		t.Fatal("expected a certificate, got nil")
	}
	if _, ok := s.files["leaf.crt"]; !ok {
		t.Error("expected certificate to be persisted to leaf.crt")
	}

	// leaf has no signer, so it is a self-signed root: there's no chain to
	// speak of, so neither chain.crt nor fullchain.crt should be written.
	if _, ok := s.files["leaf.chain.crt"]; ok {
		t.Error("expected leaf.chain.crt not to be written for a root identity")
	}
	if _, ok := s.files["leaf.fullchain.crt"]; ok {
		t.Error("expected leaf.fullchain.crt not to be written for a root identity")
	}
}

func TestCreateOrRetrieveCertificate_SerialNumberIsRandomAndPositive(t *testing.T) {
	s := newMemoryStorage()

	rootIdentity := config.IdentitiesConfig{OutputDir: "root", IsCA: true}
	leafAIdentity := config.IdentitiesConfig{OutputDir: "leaf-a", SignedBy: "root"}
	leafBIdentity := config.IdentitiesConfig{OutputDir: "leaf-b", SignedBy: "root"}

	identities := NewIdentityStore()
	identities.SetMetadata("root", rootIdentity)
	identities.SetMetadata("leaf-a", leafAIdentity)
	identities.SetMetadata("leaf-b", leafBIdentity)

	rootKey, err := createOrRetrievePrivateKey("root", rootIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating root key: %v", err)
	}
	identities.SetPrivateKey("root", rootKey)
	rootCert, err := createOrRetrieveCertificate("root", rootIdentity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating root certificate: %v", err)
	}
	identities.SetCertificate("root", rootCert)

	leafAKey, err := createOrRetrievePrivateKey("leaf-a", leafAIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating leaf-a key: %v", err)
	}
	identities.SetPrivateKey("leaf-a", leafAKey)
	leafACert, err := createOrRetrieveCertificate("leaf-a", leafAIdentity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating leaf-a certificate: %v", err)
	}

	leafBKey, err := createOrRetrievePrivateKey("leaf-b", leafBIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating leaf-b key: %v", err)
	}
	identities.SetPrivateKey("leaf-b", leafBKey)
	leafBCert, err := createOrRetrieveCertificate("leaf-b", leafBIdentity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating leaf-b certificate: %v", err)
	}

	// two siblings signed by the same issuer must not collide on serial.
	if leafACert.SerialNumber.Cmp(leafBCert.SerialNumber) == 0 {
		t.Error("expected leaf-a and leaf-b to have different serial numbers")
	}
	for name, cert := range map[string]*x509.Certificate{"root": rootCert, "leaf-a": leafACert, "leaf-b": leafBCert} {
		if cert.SerialNumber.Sign() <= 0 {
			t.Errorf("expected %s to have a positive serial number, got %v", name, cert.SerialNumber)
		}
	}
}

func TestCreateOrRetrieveCertificate_InjectsSubjectMetadata(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{
		OutputDir:               "leaf",
		CommonName:              "leaf.homelink.local",
		SubjectAlternativeNames: []string{"leaf.homelink.local", "alt.homelink.local"},
	}
	defaultSubject := config.SubjectConfig{
		Organization:       "Homelink",
		OrganizationalUnit: "Engineering",
		Country:            "HU",
		Province:           "Budapest",
		Locality:           "Budapest",
		StreetAddress:      "Main Street 1",
		PostalCode:         "1011",
		SerialNumber:       "SN-001",
	}

	key, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	identities := NewIdentityStore()
	identities.SetMetadata("leaf", identity)
	identities.SetPrivateKey("leaf", key)

	cert, err := createOrRetrieveCertificate("leaf", identity, defaultSubject, s, identities)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cert.Subject.CommonName != identity.CommonName {
		t.Errorf("expected CommonName %q, got %q", identity.CommonName, cert.Subject.CommonName)
	}
	if len(cert.DNSNames) != len(identity.SubjectAlternativeNames) {
		t.Fatalf("expected DNSNames %v, got %v", identity.SubjectAlternativeNames, cert.DNSNames)
	}
	for i, san := range identity.SubjectAlternativeNames {
		if cert.DNSNames[i] != san {
			t.Errorf("expected DNSNames[%d] = %q, got %q", i, san, cert.DNSNames[i])
		}
	}

	if got := cert.Subject.Organization; len(got) != 1 || got[0] != defaultSubject.Organization {
		t.Errorf("expected Organization %q, got %v", defaultSubject.Organization, got)
	}
	if got := cert.Subject.OrganizationalUnit; len(got) != 1 || got[0] != defaultSubject.OrganizationalUnit {
		t.Errorf("expected OrganizationalUnit %q, got %v", defaultSubject.OrganizationalUnit, got)
	}
	if got := cert.Subject.Country; len(got) != 1 || got[0] != defaultSubject.Country {
		t.Errorf("expected Country %q, got %v", defaultSubject.Country, got)
	}
	if got := cert.Subject.Province; len(got) != 1 || got[0] != defaultSubject.Province {
		t.Errorf("expected Province %q, got %v", defaultSubject.Province, got)
	}
	if got := cert.Subject.Locality; len(got) != 1 || got[0] != defaultSubject.Locality {
		t.Errorf("expected Locality %q, got %v", defaultSubject.Locality, got)
	}
	if got := cert.Subject.StreetAddress; len(got) != 1 || got[0] != defaultSubject.StreetAddress {
		t.Errorf("expected StreetAddress %q, got %v", defaultSubject.StreetAddress, got)
	}
	if got := cert.Subject.PostalCode; len(got) != 1 || got[0] != defaultSubject.PostalCode {
		t.Errorf("expected PostalCode %q, got %v", defaultSubject.PostalCode, got)
	}
	if got := cert.Subject.SerialNumber; got != defaultSubject.SerialNumber {
		t.Errorf("expected SerialNumber %q, got %q", defaultSubject.SerialNumber, got)
	}
}

func TestCreateOrRetrieveCertificate_EmptySubjectFieldsOmitted(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf", CommonName: "leaf.homelink.local"}

	key, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	identities := NewIdentityStore()
	identities.SetMetadata("leaf", identity)
	identities.SetPrivateKey("leaf", key)

	cert, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(cert.Subject.Organization) != 0 {
		t.Errorf("expected no Organization, got %v", cert.Subject.Organization)
	}
	if len(cert.Subject.OrganizationalUnit) != 0 {
		t.Errorf("expected no OrganizationalUnit, got %v", cert.Subject.OrganizationalUnit)
	}
	if len(cert.Subject.Country) != 0 {
		t.Errorf("expected no Country, got %v", cert.Subject.Country)
	}
	if len(cert.Subject.Province) != 0 {
		t.Errorf("expected no Province, got %v", cert.Subject.Province)
	}
	if len(cert.Subject.Locality) != 0 {
		t.Errorf("expected no Locality, got %v", cert.Subject.Locality)
	}
	if len(cert.Subject.StreetAddress) != 0 {
		t.Errorf("expected no StreetAddress, got %v", cert.Subject.StreetAddress)
	}
	if len(cert.Subject.PostalCode) != 0 {
		t.Errorf("expected no PostalCode, got %v", cert.Subject.PostalCode)
	}
	if cert.Subject.SerialNumber != "" {
		t.Errorf("expected no SerialNumber, got %q", cert.Subject.SerialNumber)
	}
}

func TestCreateOrRetrieveCertificate_ValidityDays(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf", ValidityDays: 30}

	key, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	identities := NewIdentityStore()
	identities.SetMetadata("leaf", identity)
	identities.SetPrivateKey("leaf", key)

	cert, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	gotDays := cert.NotAfter.Sub(cert.NotBefore).Hours() / 24
	if gotDays < 29.9 || gotDays > 30.1 {
		t.Errorf("expected ~30 days of validity, got %.2f", gotDays)
	}
}

func TestCreateOrRetrieveCertificate_ValidityDaysDefaultsTo365(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf"}

	key, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	identities := NewIdentityStore()
	identities.SetMetadata("leaf", identity)
	identities.SetPrivateKey("leaf", key)

	cert, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	gotDays := cert.NotAfter.Sub(cert.NotBefore).Hours() / 24
	if gotDays < 364.9 || gotDays > 365.1 {
		t.Errorf("expected ~365 days of validity by default, got %.2f", gotDays)
	}
}

func TestCreateOrRetrieveCertificate_IPAddresses(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf", IPAddresses: []string{"192.168.1.10", "10.0.0.1"}}

	key, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	identities := NewIdentityStore()
	identities.SetMetadata("leaf", identity)
	identities.SetPrivateKey("leaf", key)

	cert, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(cert.IPAddresses) != 2 {
		t.Fatalf("expected 2 IP SANs, got %v", cert.IPAddresses)
	}
	if !cert.IPAddresses[0].Equal(net.ParseIP("192.168.1.10")) {
		t.Errorf("expected first IP SAN 192.168.1.10, got %v", cert.IPAddresses[0])
	}
	if !cert.IPAddresses[1].Equal(net.ParseIP("10.0.0.1")) {
		t.Errorf("expected second IP SAN 10.0.0.1, got %v", cert.IPAddresses[1])
	}
}

func TestCreateOrRetrieveCertificate_InvalidIPAddress(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf", IPAddresses: []string{"not-an-ip"}}

	identities := NewIdentityStore()
	identities.SetMetadata("leaf", identity)
	identities.SetPrivateKey("leaf", mustGeneratePrivateKey(t))

	_, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, identities)
	if err == nil {
		t.Fatal("expected error for invalid ip_addresses entry, got nil")
	}
}

func TestCreateOrRetrieveCertificate_ExtendedKeyUsages(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf", ExtendedKeyUsages: []string{"client_auth"}}

	key, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	identities := NewIdentityStore()
	identities.SetMetadata("leaf", identity)
	identities.SetPrivateKey("leaf", key)

	cert, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("expected ExtKeyUsage [ClientAuth], got %v", cert.ExtKeyUsage)
	}
}

func TestCreateOrRetrieveCertificate_ExtendedKeyUsagesDefaultsToServerAuthForLeaf(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf"}

	key, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	identities := NewIdentityStore()
	identities.SetMetadata("leaf", identity)
	identities.SetPrivateKey("leaf", key)

	cert, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("expected default ExtKeyUsage [ServerAuth], got %v", cert.ExtKeyUsage)
	}
}

func TestCreateOrRetrieveCertificate_InvalidExtendedKeyUsage(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf", ExtendedKeyUsages: []string{"not_a_real_usage"}}

	identities := NewIdentityStore()
	identities.SetMetadata("leaf", identity)
	identities.SetPrivateKey("leaf", mustGeneratePrivateKey(t))

	_, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, identities)
	if err == nil {
		t.Fatal("expected error for invalid extended_key_usages entry, got nil")
	}
}

func TestCreateOrRetrieveCertificate_MaxPathLen(t *testing.T) {
	s := newMemoryStorage()
	zero := 0
	identity := config.IdentitiesConfig{OutputDir: "ca", IsCA: true, MaxPathLen: &zero}

	key, err := createOrRetrievePrivateKey("ca", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	identities := NewIdentityStore()
	identities.SetMetadata("ca", identity)
	identities.SetPrivateKey("ca", key)

	cert, err := createOrRetrieveCertificate("ca", identity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !cert.MaxPathLenZero || cert.MaxPathLen != 0 {
		t.Errorf("expected MaxPathLen 0 (MaxPathLenZero: true), got MaxPathLen=%d MaxPathLenZero=%v", cert.MaxPathLen, cert.MaxPathLenZero)
	}
}

func TestCreateOrRetrieveCertificate_MaxPathLenUnsetByDefault(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "ca", IsCA: true}

	key, err := createOrRetrievePrivateKey("ca", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	identities := NewIdentityStore()
	identities.SetMetadata("ca", identity)
	identities.SetPrivateKey("ca", key)

	cert, err := createOrRetrieveCertificate("ca", identity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cert.MaxPathLenZero {
		t.Error("expected MaxPathLenZero: false when max_path_len is unset")
	}
}

func TestCreateOrRetrieveCertificate_CommonNameAddedToSANsWhenMissing(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{
		OutputDir:               "leaf",
		CommonName:              "leaf.homelink.local",
		SubjectAlternativeNames: []string{"alt.homelink.local"},
	}

	key, err := createOrRetrievePrivateKey("leaf", identity, s)
	if err != nil {
		t.Fatalf("unexpected error generating key: %v", err)
	}

	identities := NewIdentityStore()
	identities.SetMetadata("leaf", identity)
	identities.SetPrivateKey("leaf", key)

	cert, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := []string{"leaf.homelink.local", "alt.homelink.local"}
	if len(cert.DNSNames) != len(want) {
		t.Fatalf("expected DNSNames %v, got %v", want, cert.DNSNames)
	}
	for i, name := range want {
		if cert.DNSNames[i] != name {
			t.Errorf("expected DNSNames[%d] = %q, got %q", i, name, cert.DNSNames[i])
		}
	}
}

func TestCreateOrRetrieveCertificate_IsCADrivesTemplate(t *testing.T) {
	s := newMemoryStorage()

	caIdentity := config.IdentitiesConfig{OutputDir: "ca", IsCA: true}
	leafIdentity := config.IdentitiesConfig{OutputDir: "leaf"}

	identities := NewIdentityStore()

	caKey, err := createOrRetrievePrivateKey("ca", caIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating ca key: %v", err)
	}
	identities.SetMetadata("ca", caIdentity)
	identities.SetPrivateKey("ca", caKey)
	caCert, err := createOrRetrieveCertificate("ca", caIdentity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating ca certificate: %v", err)
	}

	if !caCert.IsCA {
		t.Error("expected IsCA: true to produce a certificate with IsCA set")
	}
	if caCert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("expected a CA certificate to have the CertSign key usage")
	}

	leafKey, err := createOrRetrievePrivateKey("leaf", leafIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating leaf key: %v", err)
	}
	identities.SetMetadata("leaf", leafIdentity)
	identities.SetPrivateKey("leaf", leafKey)
	leafCert, err := createOrRetrieveCertificate("leaf", leafIdentity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating leaf certificate: %v", err)
	}

	if leafCert.IsCA {
		t.Error("expected IsCA: false (default) to produce a certificate without IsCA set")
	}
	if leafCert.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Error("expected a non-CA certificate not to have the CertSign key usage")
	}
	if leafCert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Error("expected a non-CA certificate to have ExtKeyUsageServerAuth")
	}
}

func TestCreateOrRetrieveCertificate_MissingPrivateKey(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf"}

	_, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, NewIdentityStore())
	if err == nil {
		t.Fatal("expected error when private key is missing, got nil")
	}
}

func TestCreateOrRetrieveCertificate_SignedByAnotherIdentity(t *testing.T) {
	s := newMemoryStorage()

	rootIdentity := config.IdentitiesConfig{OutputDir: "root", IsCA: true}
	leafIdentity := config.IdentitiesConfig{OutputDir: "leaf", SignedBy: "root"}

	identities := NewIdentityStore()
	identities.SetMetadata("root", rootIdentity)
	identities.SetMetadata("leaf", leafIdentity)

	rootKey, err := createOrRetrievePrivateKey("root", rootIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating root key: %v", err)
	}
	identities.SetPrivateKey("root", rootKey)

	rootCert, err := createOrRetrieveCertificate("root", rootIdentity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating root certificate: %v", err)
	}
	identities.SetCertificate("root", rootCert)

	leafKey, err := createOrRetrievePrivateKey("leaf", leafIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating leaf key: %v", err)
	}
	identities.SetPrivateKey("leaf", leafKey)

	leafCert, err := createOrRetrieveCertificate("leaf", leafIdentity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating leaf certificate: %v", err)
	}

	if err := leafCert.CheckSignatureFrom(rootCert); err != nil {
		t.Errorf("expected leaf certificate to be signed by root certificate: %v", err)
	}

	// root directly signs leaf, so per the certbot convention root is
	// excluded from both files: chain.crt is empty, fullchain.crt is just leaf.
	if chain, ok := s.files["leaf.chain.crt"]; !ok {
		t.Error("expected leaf.chain.crt to be written")
	} else if len(chain) != 0 {
		t.Errorf("expected leaf.chain.crt to be empty when signed directly by root, got %d bytes", len(chain))
	}
	if full, ok := s.files["leaf.fullchain.crt"]; !ok {
		t.Error("expected leaf.fullchain.crt to be written")
	} else if string(full) != string(s.files["leaf.crt"]) {
		t.Error("expected leaf.fullchain.crt to equal leaf.crt when signed directly by root")
	}

	// root itself is a self-signed identity: no chain/fullchain for it.
	if _, ok := s.files["root.chain.crt"]; ok {
		t.Error("expected root.chain.crt not to be written for the root identity")
	}
	if _, ok := s.files["root.fullchain.crt"]; ok {
		t.Error("expected root.fullchain.crt not to be written for the root identity")
	}
}

func TestCreateOrRetrieveCertificate_ChainExcludesRootFullChainIncludesIntermediate(t *testing.T) {
	s := newMemoryStorage()

	rootIdentity := config.IdentitiesConfig{OutputDir: "root", IsCA: true}
	intermediateIdentity := config.IdentitiesConfig{OutputDir: "intermediate", SignedBy: "root", IsCA: true}
	leafIdentity := config.IdentitiesConfig{OutputDir: "leaf", SignedBy: "intermediate"}

	identities := NewIdentityStore()
	identities.SetMetadata("root", rootIdentity)
	identities.SetMetadata("intermediate", intermediateIdentity)
	identities.SetMetadata("leaf", leafIdentity)

	rootKey, err := createOrRetrievePrivateKey("root", rootIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating root key: %v", err)
	}
	identities.SetPrivateKey("root", rootKey)
	rootCert, err := createOrRetrieveCertificate("root", rootIdentity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating root certificate: %v", err)
	}
	identities.SetCertificate("root", rootCert)

	intermediateKey, err := createOrRetrievePrivateKey("intermediate", intermediateIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating intermediate key: %v", err)
	}
	identities.SetPrivateKey("intermediate", intermediateKey)
	intermediateCert, err := createOrRetrieveCertificate("intermediate", intermediateIdentity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating intermediate certificate: %v", err)
	}
	identities.SetCertificate("intermediate", intermediateCert)

	leafKey, err := createOrRetrievePrivateKey("leaf", leafIdentity, s)
	if err != nil {
		t.Fatalf("unexpected error generating leaf key: %v", err)
	}
	identities.SetPrivateKey("leaf", leafKey)
	leafCert, err := createOrRetrieveCertificate("leaf", leafIdentity, config.SubjectConfig{}, s, identities)
	if err != nil {
		t.Fatalf("unexpected error generating leaf certificate: %v", err)
	}

	intermediatePEM := s.files["intermediate.crt"]
	leafPEM := s.files["leaf.crt"]
	rootPEM := s.files["root.crt"]

	chain := s.files["leaf.chain.crt"]
	if string(chain) != string(intermediatePEM) {
		t.Errorf("expected leaf.chain.crt to contain only the intermediate certificate")
	}
	if bytesContain(chain, rootPEM) {
		t.Error("expected leaf.chain.crt to exclude the root certificate")
	}

	fullChain := s.files["leaf.fullchain.crt"]
	wantFullChain := string(leafPEM) + string(intermediatePEM)
	if string(fullChain) != wantFullChain {
		t.Errorf("expected leaf.fullchain.crt to be leaf+intermediate, got mismatch")
	}
	if bytesContain(fullChain, rootPEM) {
		t.Error("expected leaf.fullchain.crt to exclude the root certificate")
	}

	if err := leafCert.CheckSignatureFrom(intermediateCert); err != nil {
		t.Errorf("expected leaf certificate to be signed by intermediate certificate: %v", err)
	}

	// root is a self-signed identity: no chain/fullchain for it. intermediate
	// is signed by root, so it still gets both files, even though its own
	// chain.crt ends up empty (root is directly its signer, and is excluded).
	if _, ok := s.files["root.chain.crt"]; ok {
		t.Error("expected root.chain.crt not to be written for the root identity")
	}
	if _, ok := s.files["root.fullchain.crt"]; ok {
		t.Error("expected root.fullchain.crt not to be written for the root identity")
	}
	if intermediateChain, ok := s.files["intermediate.chain.crt"]; !ok {
		t.Error("expected intermediate.chain.crt to be written")
	} else if len(intermediateChain) != 0 {
		t.Errorf("expected intermediate.chain.crt to be empty, got %d bytes", len(intermediateChain))
	}
	if intermediateFullChain, ok := s.files["intermediate.fullchain.crt"]; !ok {
		t.Error("expected intermediate.fullchain.crt to be written")
	} else if string(intermediateFullChain) != string(intermediatePEM) {
		t.Error("expected intermediate.fullchain.crt to equal intermediate.crt")
	}
}

func bytesContain(haystack, needle []byte) bool {
	return len(needle) > 0 && bytes.Contains(haystack, needle)
}

func TestCreateOrRetrieveCertificate_SignedByMissingSignerKey(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf", SignedBy: "root"}

	identities := NewIdentityStore()
	identities.SetPrivateKey("leaf", mustGeneratePrivateKey(t))

	_, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, identities)
	if err == nil {
		t.Fatal("expected error when signer private key is missing, got nil")
	}
}

func TestCreateOrRetrieveCertificate_SignedByMissingSignerCertificate(t *testing.T) {
	s := newMemoryStorage()
	identity := config.IdentitiesConfig{OutputDir: "leaf", SignedBy: "root"}

	identities := NewIdentityStore()
	identities.SetPrivateKey("leaf", mustGeneratePrivateKey(t))
	identities.SetPrivateKey("root", mustGeneratePrivateKey(t))

	_, err := createOrRetrieveCertificate("leaf", identity, config.SubjectConfig{}, s, identities)
	if err == nil {
		t.Fatal("expected error when signer certificate is missing, got nil")
	}
}

func mustGeneratePrivateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := crypto.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("unexpected error generating private key: %v", err)
	}
	return key
}
