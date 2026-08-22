package acme

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// problemTypeBadNonce is the ACME error type (RFC 8555 §6.7) returned when
// a request's Replay-Nonce was invalid or already used — the one error
// worth automatically retrying, since the fix (get a fresh nonce) is right
// there in the same response.
const problemTypeBadNonce = "urn:ietf:params:acme:error:badNonce"

// DirectoryClient is a Client that speaks RFC 8555 (JWS-signed HTTPS
// requests, nonce handling, account/order/authorization/finalize/download
// endpoints discovered from DirectoryURL) to a real ACME server.
type DirectoryClient struct {
	// DirectoryURL is the ACME server's directory endpoint —
	// LetsEncryptProductionDirectory, LetsEncryptStagingDirectory,
	// ZeroSSLDirectory, or a third party's equivalent.
	DirectoryURL string

	// ExternalAccountBinding is required by some CAs (ZeroSSL; not Let's
	// Encrypt) to tie a new ACME account to an existing account on their
	// side. Leave nil for a CA that doesn't require it — RegisterAccount
	// then omits the field entirely, which Let's Encrypt requires (sending
	// it unsolicited is a request error, not silently ignored).
	ExternalAccountBinding *ExternalAccountBinding

	// HTTPClient is used for every request. Defaults to http.DefaultClient
	// (via httpClient()) when left nil — only worth setting explicitly for
	// tests or unusual transport needs.
	HTTPClient *http.Client

	// mu guards dir and nextNonce, both populated lazily and reused across
	// calls. A DirectoryClient is normally driven sequentially by one
	// ObtainCertificate call at a time in this codebase, but the lock
	// keeps concurrent use safe rather than merely accidental-looking-safe.
	mu        sync.Mutex
	dir       *acmeDirectoryDoc
	nextNonce string
}

// acmeDirectoryDoc is the subset of RFC 8555 §7.1.1's directory object this
// client needs — the endpoint URLs it discovers everything else through.
type acmeDirectoryDoc struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
}

// acmeProblemDoc is an RFC 7807 "application/problem+json" body, which RFC
// 8555 §6.7 uses for every ACME error response.
type acmeProblemDoc struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (c *DirectoryClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return http.DefaultClient
}

// directory fetches and caches the ACME directory document.
func (c *DirectoryClient) directory() (*acmeDirectoryDoc, error) {
	c.mu.Lock()
	if c.dir != nil {
		dir := c.dir
		c.mu.Unlock()
		return dir, nil
	}
	c.mu.Unlock()

	resp, err := c.httpClient().Get(c.DirectoryURL)
	if err != nil {
		return nil, fmt.Errorf("fetch acme directory: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read acme directory: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch acme directory: status %d: %s", resp.StatusCode, string(body))
	}

	var dir acmeDirectoryDoc
	if err := json.Unmarshal(body, &dir); err != nil {
		return nil, fmt.Errorf("parse acme directory: %w", err)
	}
	if dir.NewNonce == "" || dir.NewAccount == "" || dir.NewOrder == "" {
		return nil, fmt.Errorf("acme directory missing a required endpoint (newNonce/newAccount/newOrder)")
	}

	c.mu.Lock()
	c.dir = &dir
	c.mu.Unlock()
	return &dir, nil
}

// nonce returns a Replay-Nonce to sign the next request with: whatever the
// previous response handed back (setNonce), or a freshly-fetched one via a
// HEAD request to the directory's newNonce endpoint (RFC 8555 §7.2) if none
// is cached yet.
func (c *DirectoryClient) nonce() (string, error) {
	c.mu.Lock()
	if c.nextNonce != "" {
		n := c.nextNonce
		c.nextNonce = ""
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()

	dir, err := c.directory()
	if err != nil {
		return "", err
	}

	req, err := http.NewRequest(http.MethodHead, dir.NewNonce, nil)
	if err != nil {
		return "", fmt.Errorf("build nonce request: %w", err)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch nonce: %w", err)
	}
	resp.Body.Close()

	n := resp.Header.Get("Replay-Nonce")
	if n == "" {
		return "", fmt.Errorf("fetch nonce: response has no Replay-Nonce header")
	}
	return n, nil
}

func (c *DirectoryClient) setNonce(n string) {
	if n == "" {
		return
	}
	c.mu.Lock()
	c.nextNonce = n
	c.mu.Unlock()
}

// request performs one JWS-signed ACME request (RFC 8555 §6.2): POSTs a
// flattened-JSON-serialization JWS over payload to url, signed with key.
// kid == "" means no account URL exists yet (only true for the very first
// RegisterAccount call), so the JWS embeds key's public JWK directly
// instead of a "kid"; every other call passes account.URL. payload == nil
// produces ACME's POST-as-GET empty payload (RFC 8555 §6.3).
//
// A "badNonce" problem response (the nonce was stale or already consumed)
// is retried once with a freshly-fetched nonce — everything else is
// returned as-is for the caller to interpret.
func (c *DirectoryClient) request(key *ecdsa.PrivateKey, kid, url string, payload []byte) (status int, body []byte, header http.Header, err error) {
	for attempt := range 2 {
		n, err := c.nonce()
		if err != nil {
			return 0, nil, nil, err
		}

		h := jwsHeader{Alg: "ES256", Nonce: n, URL: url}
		if kid != "" {
			h.Kid = kid
		} else {
			jwk, err := ecdsaJWK(&key.PublicKey)
			if err != nil {
				return 0, nil, nil, err
			}
			h.Jwk = &jwk
		}

		msg, err := signJWS(key, h, payload)
		if err != nil {
			return 0, nil, nil, err
		}
		reqBody, err := json.Marshal(msg)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("marshal jws: %w", err)
		}

		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(reqBody))
		if err != nil {
			return 0, nil, nil, fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("Content-Type", "application/jose+json")

		resp, err := c.httpClient().Do(req)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("do request: %w", err)
		}
		respBody, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return 0, nil, nil, fmt.Errorf("read response body: %w", readErr)
		}

		c.setNonce(resp.Header.Get("Replay-Nonce"))

		if resp.StatusCode >= 400 && attempt == 0 {
			if problem, perr := parseProblem(respBody); perr == nil && problem.Type == problemTypeBadNonce {
				continue
			}
		}

		return resp.StatusCode, respBody, resp.Header, nil
	}
	return 0, nil, nil, fmt.Errorf("request %s: retried after badNonce and still failed", url)
}

// signedRequest wraps request, turning any non-2xx status into an error —
// an ACME problem document (RFC 7807) if the body parses as one, the raw
// body otherwise.
func (c *DirectoryClient) signedRequest(key *ecdsa.PrivateKey, kid, url string, payload []byte) (status int, body []byte, header http.Header, err error) {
	status, body, header, err = c.request(key, kid, url, payload)
	if err != nil {
		return 0, nil, nil, err
	}
	if status < 200 || status >= 300 {
		if problem, perr := parseProblem(body); perr == nil {
			return 0, nil, nil, fmt.Errorf("acme error: status %d: %s: %s", status, problem.Type, problem.Detail)
		}
		return 0, nil, nil, fmt.Errorf("acme request failed: status %d: %s", status, string(body))
	}
	return status, body, header, nil
}

func parseProblem(body []byte) (*acmeProblemDoc, error) {
	var p acmeProblemDoc
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, err
	}
	if p.Type == "" {
		return nil, fmt.Errorf("not a problem document")
	}
	return &p, nil
}

// externalAccountBindingJWS builds the "externalAccountBinding" JWS RFC
// 8555 §7.3.4 requires: a JWS whose payload is the account's public JWK,
// protected header {"alg":"HS256","kid":eab.KeyID,"url":newAccountURL},
// HMAC-signed with eab.HMACKey — proving the caller also controls the
// existing (non-ACME) account eab.KeyID identifies.
func (c *DirectoryClient) externalAccountBindingJWS(pub *ecdsa.PublicKey, newAccountURL string) (json.RawMessage, error) {
	eab := c.ExternalAccountBinding

	jwk, err := ecdsaJWK(pub)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(jwk)
	if err != nil {
		return nil, fmt.Errorf("marshal jwk: %w", err)
	}

	header := struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		URL string `json:"url"`
	}{Alg: "HS256", Kid: eab.KeyID, URL: newAccountURL}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return nil, fmt.Errorf("marshal eab header: %w", err)
	}

	protected := base64.RawURLEncoding.EncodeToString(headerBytes)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)

	mac := hmac.New(sha256.New, eab.HMACKey)
	mac.Write([]byte(protected + "." + encodedPayload))

	msg := jwsMessage{
		Protected: protected,
		Payload:   encodedPayload,
		Signature: base64.RawURLEncoding.EncodeToString(mac.Sum(nil)),
	}
	return json.Marshal(msg)
}

func (c *DirectoryClient) RegisterAccount(account *Account) error {
	dir, err := c.directory()
	if err != nil {
		return fmt.Errorf("register account: %w", err)
	}

	body := map[string]any{"termsOfServiceAgreed": true}
	if c.ExternalAccountBinding != nil {
		eabJWS, err := c.externalAccountBindingJWS(&account.PrivateKey.PublicKey, dir.NewAccount)
		if err != nil {
			return fmt.Errorf("register account: external account binding: %w", err)
		}
		body["externalAccountBinding"] = eabJWS
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("register account: %w", err)
	}

	// account.URL is empty pre-registration, which is exactly what signals
	// request/signedRequest to embed a "jwk" instead of a "kid" — the
	// server doesn't know this account yet, so there's no kid to give it.
	status, _, header, err := c.signedRequest(account.PrivateKey, account.URL, dir.NewAccount, payload)
	if err != nil {
		return fmt.Errorf("register account: %w", err)
	}
	// RFC 8555 §7.3.1: 201 for a newly-created account, 200 if this key is
	// already registered — either way the account URL comes back the same.
	if status != http.StatusCreated && status != http.StatusOK {
		return fmt.Errorf("register account: unexpected status %d", status)
	}

	location := header.Get("Location")
	if location == "" {
		return fmt.Errorf("register account: response missing Location header")
	}
	account.URL = location
	return nil
}

type acmeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type orderDoc struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
	Certificate    string   `json:"certificate"`
}

// applyOrderDoc copies doc's fields onto order, leaving FinalizeURL as-is
// if doc didn't carry one (RFC 8555 doesn't repeat "finalize" on every
// subsequent GET of an order some implementations omit fields that
// haven't changed, though Let's Encrypt does include it consistently).
func applyOrderDoc(order *Order, doc orderDoc) {
	order.Status = doc.Status
	order.AuthzURLs = doc.Authorizations
	if doc.Finalize != "" {
		order.FinalizeURL = doc.Finalize
	}
	order.CertificateURL = doc.Certificate
}

func (c *DirectoryClient) NewOrder(account *Account, domains []string) (*Order, error) {
	dir, err := c.directory()
	if err != nil {
		return nil, fmt.Errorf("new order: %w", err)
	}

	identifiers := make([]acmeIdentifier, len(domains))
	for i, d := range domains {
		identifiers[i] = acmeIdentifier{Type: "dns", Value: d}
	}
	payload, err := json.Marshal(struct {
		Identifiers []acmeIdentifier `json:"identifiers"`
	}{Identifiers: identifiers})
	if err != nil {
		return nil, fmt.Errorf("new order: %w", err)
	}

	status, body, header, err := c.signedRequest(account.PrivateKey, account.URL, dir.NewOrder, payload)
	if err != nil {
		return nil, fmt.Errorf("new order: %w", err)
	}
	if status != http.StatusCreated {
		return nil, fmt.Errorf("new order: unexpected status %d", status)
	}

	var doc orderDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("new order: decode response: %w", err)
	}

	orderURL := header.Get("Location")
	if orderURL == "" {
		return nil, fmt.Errorf("new order: response missing Location header")
	}

	order := &Order{URL: orderURL, Domains: domains, FinalizeURL: doc.Finalize}
	applyOrderDoc(order, doc)
	return order, nil
}

type challengeDoc struct {
	Type   string          `json:"type"`
	URL    string          `json:"url"`
	Token  string          `json:"token"`
	Status string          `json:"status"`
	Error  *acmeProblemDoc `json:"error"`
}

type authorizationDoc struct {
	Status     string         `json:"status"`
	Identifier acmeIdentifier `json:"identifier"`
	Challenges []challengeDoc `json:"challenges"`
}

func (c *DirectoryClient) GetAuthorization(account *Account, authzURL string) (*Authorization, error) {
	status, body, _, err := c.signedRequest(account.PrivateKey, account.URL, authzURL, nil)
	if err != nil {
		return nil, fmt.Errorf("get authorization: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("get authorization: unexpected status %d", status)
	}

	var doc authorizationDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("get authorization: decode response: %w", err)
	}

	challenges := make([]Challenge, len(doc.Challenges))
	for i, ch := range doc.Challenges {
		challenges[i] = Challenge{URL: ch.URL, Type: ch.Type, Token: ch.Token, Status: ch.Status}
		if ch.Error != nil {
			challenges[i].Error = fmt.Sprintf("%s: %s", ch.Error.Type, ch.Error.Detail)
		}
	}

	return &Authorization{
		URL:        authzURL,
		Domain:     doc.Identifier.Value,
		Status:     doc.Status,
		Challenges: challenges,
	}, nil
}

func (c *DirectoryClient) AcceptChallenge(account *Account, challenge *Challenge) error {
	status, _, _, err := c.signedRequest(account.PrivateKey, account.URL, challenge.URL, []byte("{}"))
	if err != nil {
		return fmt.Errorf("accept challenge: %w", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("accept challenge: unexpected status %d", status)
	}
	return nil
}

// pollBackoff is the capped-exponential delay schedule WaitAuthorizationValid
// and FinalizeOrder's internal polling use between status checks: 1s, 2s,
// 4s, 8s, then 10s repeating. Neither honors a server Retry-After header
// yet — a reasonable fixed schedule rather than no schedule at all.
func pollBackoff(attempt int) time.Duration {
	const maxDelay = 10 * time.Second
	delay := time.Second << attempt
	if delay > maxDelay || delay <= 0 { // shift overflow guards into the cap too
		delay = maxDelay
	}
	return delay
}

const maxPollAttempts = 30

func (c *DirectoryClient) WaitAuthorizationValid(account *Account, authzURL string) (*Authorization, error) {
	var auth *Authorization
	for attempt := 0; attempt < maxPollAttempts; attempt++ {
		var err error
		auth, err = c.GetAuthorization(account, authzURL)
		if err != nil {
			return nil, fmt.Errorf("wait authorization valid: %w", err)
		}
		if auth.Status == "valid" || auth.Status == "invalid" {
			return auth, nil
		}
		time.Sleep(pollBackoff(attempt))
	}
	return nil, fmt.Errorf("wait authorization valid: timed out polling %s (last status %q)", authzURL, auth.Status)
}

func (c *DirectoryClient) FinalizeOrder(account *Account, order *Order, csr []byte) error {
	payload, err := json.Marshal(struct {
		CSR string `json:"csr"`
	}{CSR: base64.RawURLEncoding.EncodeToString(csr)})
	if err != nil {
		return fmt.Errorf("finalize order: %w", err)
	}

	status, body, _, err := c.signedRequest(account.PrivateKey, account.URL, order.FinalizeURL, payload)
	if err != nil {
		return fmt.Errorf("finalize order: %w", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("finalize order: unexpected status %d", status)
	}

	var doc orderDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("finalize order: decode response: %w", err)
	}
	applyOrderDoc(order, doc)

	// RFC 8555 §7.4: the order is commonly still "processing" right after
	// finalize returns — poll the order URL (POST-as-GET) until it settles.
	for attempt := 0; order.Status != "valid" && order.Status != "invalid"; attempt++ {
		if attempt >= maxPollAttempts {
			return fmt.Errorf("finalize order: timed out waiting for order %s (last status %q)", order.URL, order.Status)
		}
		time.Sleep(pollBackoff(attempt))

		status, body, _, err := c.signedRequest(account.PrivateKey, account.URL, order.URL, nil)
		if err != nil {
			return fmt.Errorf("finalize order: get order: %w", err)
		}
		if status != http.StatusOK {
			return fmt.Errorf("finalize order: get order: unexpected status %d", status)
		}
		var doc orderDoc
		if err := json.Unmarshal(body, &doc); err != nil {
			return fmt.Errorf("finalize order: decode order: %w", err)
		}
		applyOrderDoc(order, doc)
	}

	if order.Status == "invalid" {
		return fmt.Errorf("finalize order: order %s ended in status \"invalid\"", order.URL)
	}
	return nil
}

func (c *DirectoryClient) DownloadCertificate(account *Account, order *Order) ([]byte, error) {
	if order.CertificateURL == "" {
		return nil, fmt.Errorf("download certificate: order %s has no certificate URL (status %q)", order.URL, order.Status)
	}

	status, body, _, err := c.signedRequest(account.PrivateKey, account.URL, order.CertificateURL, nil)
	if err != nil {
		return nil, fmt.Errorf("download certificate: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("download certificate: unexpected status %d", status)
	}
	return body, nil
}

var _ Client = (*DirectoryClient)(nil)
