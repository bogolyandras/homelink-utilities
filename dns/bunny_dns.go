package dns

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// bunnyAPIBase is bunny.net's API base URL.
const bunnyAPIBase = "https://api.bunny.net"

// bunnyDNSRecordTypeTXT is bunny.net's numeric DNS record type code for TXT
// records (used both when creating a record and when decoding the zone
// listing).
const bunnyDNSRecordTypeTXT = 3

// bunnyRecordTTL is the TTL (in seconds) set on records this provider
// creates. Short, since callers are expected to remove a record via
// DeleteTXTRecord shortly after creating it, not leave it long-lived.
const bunnyRecordTTL = 300

// BunnyDNS manages TXT records through the bunny.net DNS API
// (https://api.bunny.net/dnszone), authenticated with an account API key
// sent as the AccessKey header. See
// https://bunny.net/docs/reference/dnszonepublic_addrecord.
type BunnyDNS struct {
	// APIKey is the bunny.net account API key. It grants access to the
	// whole account, not just DNS, so scope/rotate it accordingly.
	APIKey string
}

// bunnyZone is the subset of bunny.net's DNS zone object this package
// needs: the zone's numeric ID and its apex domain.
type bunnyZone struct {
	Id     int64  `json:"Id"`
	Domain string `json:"Domain"`
}

type bunnyZoneListResponse struct {
	Items []bunnyZone `json:"Items"`
}

type bunnyCreateRecordRequest struct {
	Type  int    `json:"Type"`
	Name  string `json:"Name"`
	Value string `json:"Value"`
	Ttl   int    `json:"Ttl"`
}

type bunnyRecord struct {
	Id int64 `json:"Id"`
}

// CreateTXTRecord implements dns.Provider. name is a fully-qualified record
// name (e.g. "foo.sub.example.com") — this package has no opinion on what
// it means, it just needs to know which zone owns it and what to call it
// relative to that zone's apex.
func (b *BunnyDNS) CreateTXTRecord(name, value string) (string, error) {
	zone, err := b.findZone(name)
	if err != nil {
		return "", fmt.Errorf("create TXT record %q: %w", name, err)
	}

	reqBody := bunnyCreateRecordRequest{
		Type:  bunnyDNSRecordTypeTXT,
		Name:  zoneRelativeName(name, zone.Domain),
		Value: value,
		Ttl:   bunnyRecordTTL,
	}

	var record bunnyRecord
	path := fmt.Sprintf("/dnszone/%d/records", zone.Id)
	if err := b.do(http.MethodPut, path, reqBody, &record); err != nil {
		return "", fmt.Errorf("create TXT record %q: %w", name, err)
	}

	return strconv.FormatInt(record.Id, 10), nil
}

// DeleteTXTRecord implements dns.Provider.
func (b *BunnyDNS) DeleteTXTRecord(name, recordID string) error {
	zone, err := b.findZone(name)
	if err != nil {
		return fmt.Errorf("delete TXT record %s (%q): %w", recordID, name, err)
	}

	path := fmt.Sprintf("/dnszone/%d/records/%s", zone.Id, recordID)
	status, body, err := b.request(http.MethodDelete, path, nil)
	if err != nil {
		return fmt.Errorf("delete TXT record %s (%q): %w", recordID, name, err)
	}
	// DeleteTXTRecord is idempotent (see dns.Provider's doc): a record
	// that's already gone — removed by an earlier call, or a stale/
	// malformed recordID — counts as success, not an error.
	if status == http.StatusNotFound {
		return nil
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("delete TXT record %s (%q): status %d: %s", recordID, name, status, string(body))
	}
	return nil
}

// findZone locates the bunny.net DNS zone that owns the fully-qualified
// name by suffix match against every zone the API key can see, preferring
// the longest (i.e. most specific) matching apex if more than one zone
// qualifies — e.g. "sub.example.com" matches both an "example.com" zone
// and a "sub.example.com" zone, if both exist.
func (b *BunnyDNS) findZone(name string) (*bunnyZone, error) {
	// bunny.net paginates /dnszone; perPage=1000 covers any account this
	// tool is realistically pointed at without walking further pages.
	var list bunnyZoneListResponse
	if err := b.do(http.MethodGet, "/dnszone?page=1&perPage=1000", nil, &list); err != nil {
		return nil, fmt.Errorf("list DNS zones: %w", err)
	}

	var best *bunnyZone
	for i := range list.Items {
		zone := &list.Items[i]
		if zone.Domain == "" {
			continue
		}
		if name != zone.Domain && !strings.HasSuffix(name, "."+zone.Domain) {
			continue
		}
		if best == nil || len(zone.Domain) > len(best.Domain) {
			best = zone
		}
	}
	if best == nil {
		return nil, fmt.Errorf("no bunny.net DNS zone found for name %q", name)
	}
	return best, nil
}

// zoneRelativeName strips zoneApex from the fully-qualified name, leaving
// just the label(s) bunny.net's API expects relative to the zone — e.g.
// "foo.sub" for name "foo.sub.example.com" and zoneApex "example.com".
// name equal to zoneApex itself (a record at the zone's bare apex) maps to
// "", bunny.net's convention for that case.
func zoneRelativeName(name, zoneApex string) string {
	if name == zoneApex {
		return ""
	}
	return strings.TrimSuffix(name, "."+zoneApex)
}

// do performs a bunny.net API request, JSON-encoding reqBody (if non-nil)
// as the request body and JSON-decoding a successful response into
// respBody (if non-nil), returning an error for any non-2xx status.
func (b *BunnyDNS) do(method, path string, reqBody, respBody any) error {
	status, data, err := b.request(method, path, reqBody)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("bunny API %s %s: status %d: %s", method, path, status, string(data))
	}
	if respBody != nil && len(data) > 0 {
		if err := json.Unmarshal(data, respBody); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// request performs a single bunny.net API call and returns the raw
// status/body, without interpreting the status — callers decide what
// counts as success (DeleteTXTRecord treats 404 as success, everything
// else via do treats only 2xx as success).
func (b *BunnyDNS) request(method, path string, reqBody any) (status int, body []byte, err error) {
	var reader io.Reader
	if reqBody != nil {
		data, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, fmt.Errorf("marshal request body: %w", err)
		}
		reader = bytes.NewReader(data)
	}

	req, err := http.NewRequest(method, bunnyAPIBase+path, reader)
	if err != nil {
		return 0, nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("AccessKey", b.APIKey)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("do request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read response body: %w", err)
	}

	return resp.StatusCode, respBody, nil
}

var _ Provider = (*BunnyDNS)(nil)
