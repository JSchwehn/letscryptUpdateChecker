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
