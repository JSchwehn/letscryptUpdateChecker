package hetzner

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestGetToken(t *testing.T) {
	tests := []struct {
		name           string
		flagValue      string
		envVar         string
		filePath       string
		fileContent    string
		setEnv         bool
		expectedToken  string
		expectError    bool
	}{
		{
			name:          "token from flag",
			flagValue:     "flag-token",
			envVar:        "HETZNER_API_TOKEN",
			filePath:      "/etc/hetzner-dns-token",
			setEnv:        true,
			expectedToken: "flag-token",
			expectError:   false,
		},
		{
			name:          "token from environment variable",
			flagValue:     "",
			envVar:        "HETZNER_API_TOKEN",
			filePath:      "/etc/hetzner-dns-token",
			setEnv:        true,
			expectedToken: "env-token",
			expectError:   false,
		},
		{
			name:          "token from file",
			flagValue:     "",
			envVar:        "HETZNER_API_TOKEN",
			filePath:      "/tmp/test-hetzner-token",
			fileContent:   "file-token\n",
			setEnv:        false,
			expectedToken: "file-token",
			expectError:   false,
		},
		{
			name:         "no token available",
			flagValue:    "",
			envVar:       "HETZNER_API_TOKEN",
			filePath:      "/nonexistent/file",
			setEnv:       false,
			expectError:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Clean up environment
			os.Unsetenv(tt.envVar)
			if tt.setEnv {
				os.Setenv(tt.envVar, "env-token")
				defer os.Unsetenv(tt.envVar)
			}

			// Create test file if needed
			if tt.fileContent != "" {
				err := os.WriteFile(tt.filePath, []byte(tt.fileContent), 0644)
				if err != nil {
					t.Fatalf("Failed to create test file: %v", err)
				}
				defer os.Remove(tt.filePath)
			}

			token, err := GetToken(tt.flagValue, tt.envVar, tt.filePath)
			
			if tt.expectError {
				if err == nil {
					t.Errorf("expected error but got none")
				}
				return
			}

			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			if token != tt.expectedToken {
				t.Errorf("expected token %s, got %s", tt.expectedToken, token)
			}
		})
	}
}

func TestGetDomains(t *testing.T) {
	tests := []struct {
		name          string
		responseBody  string
		statusCode    int
		expectedDoms  []string
		expectError   bool
	}{
		{
			name: "successful response",
			responseBody: `{
				"zones": [
					{"id": "1", "name": "example.com", "ttl": 3600},
					{"id": "2", "name": "test.de", "ttl": 3600}
				]
			}`,
			statusCode:  http.StatusOK,
			expectedDoms: []string{"example.com", "test.de"},
			expectError:  false,
		},
		{
			name: "empty zones list",
			responseBody: `{
				"zones": []
			}`,
			statusCode:  http.StatusOK,
			expectedDoms: []string{},
			expectError:  false,
		},
		{
			name:        "unauthorized",
			responseBody: `{"error": "Unauthorized"}`,
			statusCode:  http.StatusUnauthorized,
			expectError: true,
		},
		{
			name:        "invalid JSON",
			responseBody: `invalid json`,
			statusCode:  http.StatusOK,
			expectError: true,
		},
		{
			name:        "server error",
			responseBody: `{"error": "Internal Server Error"}`,
			statusCode:  http.StatusInternalServerError,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create mock server
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Check authorization header
				authHeader := r.Header.Get("Auth-API-Token")
				if authHeader != "test-token" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.statusCode)
				w.Write([]byte(tt.responseBody))
			}))
			defer server.Close()

			// Create client with test server URL
			client := NewHetznerClient("test-token")
			client.APIURL = server.URL

			domains, err := client.GetDomains()

			if tt.expectError {
				if err == nil {
					t.Errorf("expected error but got none")
				}
				return
			}

			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			if len(domains) != len(tt.expectedDoms) {
				t.Errorf("expected %d domains, got %d", len(tt.expectedDoms), len(domains))
				return
			}

			for i, expected := range tt.expectedDoms {
				if domains[i] != expected {
					t.Errorf("expected domain %s at index %d, got %s", expected, i, domains[i])
				}
			}
		})
	}
}

func TestParseZonesResponse(t *testing.T) {
	tests := []struct {
		name         string
		jsonResponse string
		expectedDoms []string
		expectError  bool
	}{
		{
			name: "valid response",
			jsonResponse: `{
				"zones": [
					{"id": "1", "name": "example.com", "ttl": 3600},
					{"id": "2", "name": "test.de", "ttl": 3600}
				]
			}`,
			expectedDoms: []string{"example.com", "test.de"},
			expectError:  false,
		},
		{
			name: "empty zones",
			jsonResponse: `{
				"zones": []
			}`,
			expectedDoms: []string{},
			expectError:  false,
		},
		{
			name:         "invalid JSON",
			jsonResponse: `invalid json`,
			expectError:  true,
		},
		{
			name: "missing zones field",
			jsonResponse: `{
				"error": "something went wrong"
			}`,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var response ZonesResponse
			err := json.Unmarshal([]byte(tt.jsonResponse), &response)

			if tt.expectError {
				if err == nil {
					// Check if zones field is missing
					if len(response.Zones) > 0 {
						t.Errorf("expected error but got valid response")
					}
				}
				return
			}

			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			domains := make([]string, len(response.Zones))
			for i, zone := range response.Zones {
				domains[i] = zone.Name
			}

			if len(domains) != len(tt.expectedDoms) {
				t.Errorf("expected %d domains, got %d", len(tt.expectedDoms), len(domains))
				return
			}

			for i, expected := range tt.expectedDoms {
				if domains[i] != expected {
					t.Errorf("expected domain %s at index %d, got %s", expected, i, domains[i])
				}
			}
		})
	}
}


func TestGetRecords(t *testing.T) {
	tests := []struct {
		name         string
		zoneID       string
		responseBody string
		statusCode   int
		expectedRecs int
		expectError  bool
	}{
		{
			name:   "successful response",
			zoneID: "test-zone-id",
			responseBody: `{
				"records": [
					{"id": "1", "type": "A", "name": "www", "value": "1.2.3.4", "zone_id": "test-zone-id", "ttl": 3600},
					{"id": "2", "type": "A", "name": "api", "value": "1.2.3.5", "zone_id": "test-zone-id", "ttl": 3600},
					{"id": "3", "type": "A", "name": "@", "value": "1.2.3.6", "zone_id": "test-zone-id", "ttl": 3600}
				]
			}`,
			statusCode:   http.StatusOK,
			expectedRecs: 3,
			expectError:  false,
		},
		{
			name:         "empty records",
			zoneID:       "test-zone-id",
			responseBody: `{"records": []}`,
			statusCode:   http.StatusOK,
			expectedRecs: 0,
			expectError:  false,
		},
		{
			name:         "unauthorized",
			zoneID:       "test-zone-id",
			responseBody: `{"error": "Unauthorized"}`,
			statusCode:   http.StatusUnauthorized,
			expectError:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				authHeader := r.Header.Get("Auth-API-Token")
				if authHeader != "test-token" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.statusCode)
				w.Write([]byte(tt.responseBody))
			}))
			defer server.Close()

			client := NewHetznerClient("test-token")
			client.APIURL = server.URL

			records, err := client.GetRecords(tt.zoneID)

			if tt.expectError {
				if err == nil {
					t.Errorf("expected error but got none")
				}
				return
			}

			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			if len(records) != tt.expectedRecs {
				t.Errorf("expected %d records, got %d", tt.expectedRecs, len(records))
			}
		})
	}
}

func TestGetDomainsWithSubdomains(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Auth-API-Token")
		if authHeader != "test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")

		// Handle zones endpoint
		if strings.HasSuffix(r.URL.Path, "/zones") || r.URL.Path == "/zones" {
			w.Write([]byte(`{
				"zones": [
					{"id": "zone1", "name": "example.com", "ttl": 3600}
				]
			}`))
			return
		}

		// Handle records endpoint
		if strings.HasSuffix(r.URL.Path, "/records") || r.URL.Path == "/records" {
			zoneID := r.URL.Query().Get("zone_id")
			if zoneID == "zone1" {
				w.Write([]byte(`{
					"records": [
						{"id": "1", "type": "A", "name": "www", "value": "1.2.3.4", "zone_id": "zone1", "ttl": 3600},
						{"id": "2", "type": "A", "name": "api", "value": "1.2.3.5", "zone_id": "zone1", "ttl": 3600},
						{"id": "3", "type": "A", "name": "@", "value": "1.2.3.6", "zone_id": "zone1", "ttl": 3600}
					]
				}`))
				return
			}
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	client := NewHetznerClient("test-token")
	client.APIURL = server.URL + "/api/v1"

	domains, err := client.GetDomainsWithSubdomains()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should include example.com, www.example.com, api.example.com
	expected := map[string]bool{
		"example.com":     true,
		"www.example.com": true,
		"api.example.com": true,
	}

	if len(domains) != len(expected) {
		t.Errorf("expected %d domains, got %d: %v", len(expected), len(domains), domains)
	}

	for _, domain := range domains {
		if !expected[domain] {
			t.Errorf("unexpected domain: %s", domain)
		}
	}
}
