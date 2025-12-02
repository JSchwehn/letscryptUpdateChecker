package hetzner

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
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

