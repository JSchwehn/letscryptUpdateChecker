package hetzner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

const (
	// DefaultHetznerAPIURL is the default Hetzner DNS API endpoint
	DefaultHetznerAPIURL = "https://dns.hetzner.com/api/v1"
	// DefaultTokenPath is the default path to the Hetzner DNS token file
	DefaultTokenPath = "/etc/hetzner-dns-token"
)

// HetznerClient is a client for interacting with the Hetzner DNS API
type HetznerClient struct {
	APIURL string
	Token  string
	client *http.Client
}

// NewHetznerClient creates a new Hetzner DNS API client
func NewHetznerClient(token string) *HetznerClient {
	return &HetznerClient{
		APIURL: DefaultHetznerAPIURL,
		Token:  token,
		client: &http.Client{},
	}
}

// Zone represents a DNS zone from Hetzner API
type Zone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	TTL  int    `json:"ttl"`
}

// ZonesResponse represents the response from Hetzner API zones endpoint
type ZonesResponse struct {
	Zones []Zone `json:"zones"`
}

// Record represents a DNS record from Hetzner API
type Record struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Value  string `json:"value"`
	ZoneID string `json:"zone_id"`
	TTL    int    `json:"ttl"`
}

// RecordsResponse represents the response from Hetzner API records endpoint
type RecordsResponse struct {
	Records []Record `json:"records"`
}

// GetDomains retrieves all domains (zones) from Hetzner DNS API
func (c *HetznerClient) GetDomains() ([]string, error) {
	url := fmt.Sprintf("%s/zones", c.APIURL)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Auth-API-Token", c.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to execute request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	var zonesResponse ZonesResponse
	if err := json.Unmarshal(body, &zonesResponse); err != nil {
		return nil, fmt.Errorf("failed to parse JSON response: %w", err)
	}

	domains := make([]string, len(zonesResponse.Zones))
	for i, zone := range zonesResponse.Zones {
		domains[i] = zone.Name
	}

	return domains, nil
}

// GetRecords retrieves all DNS records for a specific zone
func (c *HetznerClient) GetRecords(zoneID string) ([]Record, error) {
	url := fmt.Sprintf("%s/records?zone_id=%s", c.APIURL, zoneID)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Auth-API-Token", c.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to execute request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	var recordsResponse RecordsResponse
	if err := json.Unmarshal(body, &recordsResponse); err != nil {
		return nil, fmt.Errorf("failed to parse JSON response: %w", err)
	}

	return recordsResponse.Records, nil
}

// GetDomainsWithSubdomains retrieves all domains and their subdomains from Hetzner DNS API
func (c *HetznerClient) GetDomainsWithSubdomains() ([]string, error) {
	zones, err := c.GetZones()
	if err != nil {
		return nil, err
	}

	domains := make([]string, 0)
	seen := make(map[string]bool)

	for _, zone := range zones {
		// Add main domain
		if !seen[zone.Name] {
			domains = append(domains, zone.Name)
			seen[zone.Name] = true
		}

		// Get records for this zone
		records, err := c.GetRecords(zone.ID)
		if err != nil {
			// Log error but continue with other zones
			continue
		}

		// Extract subdomains from records
		for _, record := range records {
			// Only consider A, AAAA, CNAME records that represent subdomains
			if record.Type == "A" || record.Type == "AAAA" || record.Type == "CNAME" {
				// Record name can be "@" for root domain, empty, or a subdomain
				if record.Name == "" || record.Name == "@" {
					continue
				}

				// Construct full domain name
				var fullDomain string
				recordName := strings.TrimSuffix(record.Name, ".")
				
				if strings.HasSuffix(recordName, "."+zone.Name) {
					// Already includes zone name (FQDN)
					fullDomain = recordName
				} else if recordName == zone.Name {
					// Exact match, skip (already added as main domain)
					continue
				} else {
					// Subdomain - combine with zone name
					fullDomain = recordName + "." + zone.Name
				}

				// Remove trailing dot if present
				fullDomain = strings.TrimSuffix(fullDomain, ".")

				// Only add if it's actually a subdomain (not the main domain)
				if fullDomain != zone.Name && !seen[fullDomain] {
					domains = append(domains, fullDomain)
					seen[fullDomain] = true
				}
			}
		}
	}

	return domains, nil
}

// GetZones retrieves all zones from Hetzner DNS API (returns Zone objects with IDs)
func (c *HetznerClient) GetZones() ([]Zone, error) {
	url := fmt.Sprintf("%s/zones", c.APIURL)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Auth-API-Token", c.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to execute request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	var zonesResponse ZonesResponse
	if err := json.Unmarshal(body, &zonesResponse); err != nil {
		return nil, fmt.Errorf("failed to parse JSON response: %w", err)
	}

	return zonesResponse.Zones, nil
}

// GetToken retrieves the Hetzner API token from multiple sources with priority:
// 1. CLI flag parameter (flagValue)
// 2. Environment variable (envVar)
// 3. File path (filePath, default: /etc/hetzner-dns-token)
func GetToken(flagValue string, envVar string, filePath string) (string, error) {
	// Priority 1: CLI flag parameter
	if flagValue != "" {
		return strings.TrimSpace(flagValue), nil
	}

	// Priority 2: Environment variable
	if envValue := os.Getenv(envVar); envValue != "" {
		return strings.TrimSpace(envValue), nil
	}

	// Priority 3: File
	if filePath == "" {
		filePath = DefaultTokenPath
	}

	content, err := os.ReadFile(filePath)
	if err != nil {
		return "", fmt.Errorf("failed to read token file %s: %w", filePath, err)
	}

	token := strings.TrimSpace(string(content))
	if token == "" {
		return "", fmt.Errorf("token file %s is empty", filePath)
	}

	return token, nil
}
