package certchecker

import (
	"testing"
	"time"
)

func TestCheckCertificate(t *testing.T) {
	tests := []struct {
		name           string
		domain         string
		port           int
		expectError    bool
		expectExpired  bool
		minDaysRemaining int
	}{
		{
			name:           "valid domain",
			domain:         "google.com",
			port:           443,
			expectError:    false,
			expectExpired:  false,
			minDaysRemaining: 1,
		},
		{
			name:        "invalid domain",
			domain:      "invalid-domain-that-does-not-exist-12345.com",
			port:        443,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := CheckCertificate(tt.domain, tt.port)
			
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

			if info.Domain != tt.domain {
				t.Errorf("expected domain %s, got %s", tt.domain, info.Domain)
			}

			if tt.expectExpired && info.Status != StatusExpired {
				t.Errorf("expected expired status, got %s", info.Status)
			}

			if tt.minDaysRemaining > 0 && info.DaysRemaining < tt.minDaysRemaining {
				t.Errorf("expected at least %d days remaining, got %d", tt.minDaysRemaining, info.DaysRemaining)
			}
		})
	}
}

func TestCalculateDaysRemaining(t *testing.T) {
	tests := []struct {
		name           string
		expiryDate     time.Time
		expectedDays   int
	}{
		{
			name:         "30 days remaining",
			expiryDate:   time.Now().Add(30 * 24 * time.Hour),
			expectedDays: 30,
		},
		{
			name:         "0 days remaining (today)",
			expiryDate:   time.Now(),
			expectedDays: 0,
		},
		{
			name:         "expired",
			expiryDate:   time.Now().Add(-1 * 24 * time.Hour),
			expectedDays: -1,
		},
		{
			name:         "365 days remaining",
			expiryDate:   time.Now().Add(365 * 24 * time.Hour),
			expectedDays: 365,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			days := calculateDaysRemaining(tt.expiryDate)
			// Allow 1 day difference due to time precision
			if abs(days-tt.expectedDays) > 1 {
				t.Errorf("expected %d days, got %d", tt.expectedDays, days)
			}
		})
	}
}

func TestDetermineStatus(t *testing.T) {
	tests := []struct {
		name           string
		daysRemaining  int
		threshold      int
		expectedStatus Status
	}{
		{
			name:           "expired",
			daysRemaining: -1,
			threshold:      30,
			expectedStatus: StatusExpired,
		},
		{
			name:           "warning - below threshold",
			daysRemaining: 15,
			threshold:      30,
			expectedStatus: StatusWarning,
		},
		{
			name:           "warning - exactly at threshold",
			daysRemaining: 30,
			threshold:      30,
			expectedStatus: StatusWarning,
		},
		{
			name:           "ok - above threshold",
			daysRemaining: 31,
			threshold:      30,
			expectedStatus: StatusOK,
		},
		{
			name:           "ok - zero threshold",
			daysRemaining: 1,
			threshold:      0,
			expectedStatus: StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status := determineStatus(tt.daysRemaining, tt.threshold)
			if status != tt.expectedStatus {
				t.Errorf("expected status %s, got %s", tt.expectedStatus, status)
			}
		})
	}
}

func TestParseDomainList(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		expected []string
	}{
		{
			name:     "simple list",
			content:  "google.com\ngithub.com\n",
			expected: []string{"google.com", "github.com"},
		},
		{
			name:     "with empty lines",
			content:  "google.com\n\ngithub.com\n",
			expected: []string{"google.com", "github.com"},
		},
		{
			name:     "with whitespace",
			content:  "  google.com  \n  github.com  \n",
			expected: []string{"google.com", "github.com"},
		},
		{
			name:     "with comments",
			content:  "# comment\ngoogle.com\n# another comment\ngithub.com\n",
			expected: []string{"google.com", "github.com"},
		},
		{
			name:     "empty file",
			content:  "",
			expected: []string{},
		},
		{
			name:     "only comments and empty lines",
			content:  "# comment\n\n# another comment\n",
			expected: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			domains := ParseDomainList(tt.content)
			if len(domains) != len(tt.expected) {
				t.Errorf("expected %d domains, got %d", len(tt.expected), len(domains))
				return
			}
			for i, expected := range tt.expected {
				if domains[i] != expected {
					t.Errorf("expected domain %s at index %d, got %s", expected, i, domains[i])
				}
			}
		})
	}
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func TestExpandDomainsWithSubdomains(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		expected int // Minimum expected domains (should be at least input + common subdomains)
	}{
		{
			name:     "single domain",
			input:    []string{"example.com"},
			expected: 20, // 1 original + common subdomains
		},
		{
			name:     "multiple domains",
			input:    []string{"example.com", "test.de"},
			expected: 40, // 2 original + common subdomains for each
		},
		{
			name:     "domain with www",
			input:    []string{"www.example.com"},
			expected: 20, // Should still add subdomains for base domain
		},
		{
			name:     "empty input",
			input:    []string{},
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ExpandDomainsWithSubdomains(tt.input)
			if len(result) < tt.expected {
				t.Errorf("expected at least %d domains, got %d", tt.expected, len(result))
			}
			// Check that original domains are included
			for _, inputDomain := range tt.input {
				found := false
				for _, resultDomain := range result {
					if resultDomain == inputDomain {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("expected domain %s to be in result", inputDomain)
				}
			}
		})
	}
}

