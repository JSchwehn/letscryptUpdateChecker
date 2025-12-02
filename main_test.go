package main

import (
	"os"
	"testing"

	"letsEncryptUpdateReminder/certchecker"
)

func TestParseDomainListIntegration(t *testing.T) {
	// Create a temporary domain list file
	content := `# Test domains
google.com
github.com

# Another domain
example.com
`
	
	tmpfile, err := os.CreateTemp("", "domains_test_*.txt")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpfile.Name())

	if _, err := tmpfile.Write([]byte(content)); err != nil {
		t.Fatalf("Failed to write to temp file: %v", err)
	}
	if err := tmpfile.Close(); err != nil {
		t.Fatalf("Failed to close temp file: %v", err)
	}

	// Read and parse
	fileContent, err := os.ReadFile(tmpfile.Name())
	if err != nil {
		t.Fatalf("Failed to read temp file: %v", err)
	}

	domains := certchecker.ParseDomainList(string(fileContent))
	expected := []string{"google.com", "github.com", "example.com"}

	if len(domains) != len(expected) {
		t.Errorf("expected %d domains, got %d", len(expected), len(domains))
	}

	for i, exp := range expected {
		if domains[i] != exp {
			t.Errorf("expected domain %s at index %d, got %s", exp, i, domains[i])
		}
	}
}

func TestRemoveDuplicates(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		expected []string
	}{
		{
			name:     "no duplicates",
			input:    []string{"example.com", "test.de", "domain.org"},
			expected: []string{"example.com", "test.de", "domain.org"},
		},
		{
			name:     "with duplicates",
			input:    []string{"example.com", "test.de", "example.com", "domain.org", "test.de"},
			expected: []string{"example.com", "test.de", "domain.org"},
		},
		{
			name:     "empty slice",
			input:    []string{},
			expected: []string{},
		},
		{
			name:     "all duplicates",
			input:    []string{"example.com", "example.com", "example.com"},
			expected: []string{"example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := removeDuplicates(tt.input)

			if len(result) != len(tt.expected) {
				t.Errorf("expected %d domains, got %d", len(tt.expected), len(result))
				return
			}

			for i, exp := range tt.expected {
				if result[i] != exp {
					t.Errorf("expected domain %s at index %d, got %s", exp, i, result[i])
				}
			}
		})
	}
}

func TestParseIgnorePatterns(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []string
	}{
		{
			name:     "empty string",
			input:    "",
			expected: []string{},
		},
		{
			name:     "single pattern",
			input:    "failed to verify certificate",
			expected: []string{"failed to verify certificate"},
		},
		{
			name:     "multiple patterns",
			input:    "failed to verify certificate,unrecognized name",
			expected: []string{"failed to verify certificate", "unrecognized name"},
		},
		{
			name:     "with spaces",
			input:    "failed to verify certificate, unrecognized name ",
			expected: []string{"failed to verify certificate", "unrecognized name"},
		},
		{
			name:     "case insensitive",
			input:    "FAILED TO VERIFY",
			expected: []string{"failed to verify"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseIgnorePatterns(tt.input)

			if len(result) != len(tt.expected) {
				t.Errorf("expected %d patterns, got %d", len(tt.expected), len(result))
				return
			}

			for i, exp := range tt.expected {
				if result[i] != exp {
					t.Errorf("expected pattern %s at index %d, got %s", exp, i, result[i])
				}
			}
		})
	}
}

func TestIsIgnoredError(t *testing.T) {
	patterns := []string{"failed to verify certificate", "unrecognized name"}

	tests := []struct {
		name         string
		errorMsg     string
		patterns     []string
		shouldIgnore bool
	}{
		{
			name:         "matches pattern",
			errorMsg:     "tls: failed to verify certificate: x509: certificate is valid for",
			patterns:     patterns,
			shouldIgnore: true,
		},
		{
			name:         "matches second pattern",
			errorMsg:     "remote error: tls: unrecognized name",
			patterns:     patterns,
			shouldIgnore: true,
		},
		{
			name:         "case insensitive match",
			errorMsg:     "FAILED TO VERIFY CERTIFICATE",
			patterns:     patterns,
			shouldIgnore: true,
		},
		{
			name:         "no match",
			errorMsg:     "connection refused",
			patterns:     patterns,
			shouldIgnore: false,
		},
		{
			name:         "empty patterns",
			errorMsg:     "any error",
			patterns:     []string{},
			shouldIgnore: false,
		},
		{
			name:         "partial match",
			errorMsg:     "failed to verify certificate: x509: certificate",
			patterns:     patterns,
			shouldIgnore: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isIgnoredError(tt.errorMsg, tt.patterns)
			if result != tt.shouldIgnore {
				t.Errorf("expected ignore=%v, got %v for error: %s", tt.shouldIgnore, result, tt.errorMsg)
			}
		})
	}
}



