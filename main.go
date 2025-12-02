package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"letsEncryptUpdateReminder/certchecker"
	"letsEncryptUpdateReminder/hetzner"
)

func main() {
	var (
		filePath     = flag.String("file", "domains.txt", "Path to the domain list file")
		port         = flag.Int("port", 443, "Port for TLS connection")
		threshold    = flag.Int("threshold", 30, "Warning threshold in days")
		useHetzner   = flag.Bool("hetzner", false, "Fetch domains from Hetzner DNS API")
		hetznerToken = flag.String("hetzner-token", "", "Hetzner API token (or use HETZNER_API_TOKEN env var or /etc/hetzner-dns-token file)")
		ignoreErrors = flag.String("ignore-errors", "", "Comma-separated list of error patterns to ignore (e.g., 'failed to verify certificate,unrecognized name')")
	)
	flag.Parse()

	// Parse ignore error patterns
	ignorePatterns := parseIgnorePatterns(*ignoreErrors)

	var domains []string

	// Get domains from file if not using Hetzner exclusively
	if !*useHetzner || *filePath != "domains.txt" {
		content, err := os.ReadFile(*filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading file %s: %v\n", *filePath, err)
			os.Exit(1)
		}

		fileDomains := certchecker.ParseDomainList(string(content))
		domains = append(domains, fileDomains...)
	}

	// Get domains from Hetzner if requested
	if *useHetzner {
		token, err := hetzner.GetToken(*hetznerToken, "HETZNER_API_TOKEN", hetzner.DefaultTokenPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error getting Hetzner token: %v\n", err)
			os.Exit(1)
		}

		client := hetzner.NewHetznerClient(token)
		hetznerDomains, err := client.GetDomains()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error fetching domains from Hetzner: %v\n", err)
			os.Exit(1)
		}

		domains = append(domains, hetznerDomains...)
	}

	// Remove duplicates
	domains = removeDuplicates(domains)

	if len(domains) == 0 {
		fmt.Fprintf(os.Stderr, "No domains found\n")
		os.Exit(1)
	}

	// Check certificates for all domains
	var successResults []*certchecker.CertificateInfo
	var errorResults []*certchecker.CertificateInfo
	hasWarning := false
	hasExpired := false
	hasUnexpectedError := false

	for _, domain := range domains {
		info, err := certchecker.CheckCertificateWithThreshold(domain, *port, *threshold)
		if err != nil {
			info.Status = certchecker.StatusError
			info.Error = err
		}

		// Check if error should be ignored
		if info.Status == certchecker.StatusError && info.Error != nil {
			if isIgnoredError(info.Error.Error(), ignorePatterns) {
				// Mark as ignored, don't add to error results
				continue
			}
			errorResults = append(errorResults, info)
			hasUnexpectedError = true
		} else {
			successResults = append(successResults, info)
			// Determine status for exit code
			if info.Status == certchecker.StatusExpired {
				hasExpired = true
			}
			if info.Status == certchecker.StatusWarning {
				hasWarning = true
			}
		}
	}

	// Print successful results first
	if len(successResults) > 0 {
		fmt.Println("Checking SSL certificates...")
		fmt.Println(strings.Repeat("=", 80))
		fmt.Printf("%-40s %-20s %-15s %-10s\n", "Domain", "Expiry Date", "Days Remaining", "Status")
		fmt.Println(strings.Repeat("-", 80))

		for _, info := range successResults {
			printCertificateInfo(info)
		}

		fmt.Println(strings.Repeat("=", 80))
	}

	// Print errors separately
	if len(errorResults) > 0 {
		if len(successResults) > 0 {
			fmt.Println()
		}
		fmt.Println("Errors:")
		fmt.Println(strings.Repeat("=", 80))
		fmt.Printf("%-40s %-50s\n", "Domain", "Error")
		fmt.Println(strings.Repeat("-", 80))

		for _, info := range errorResults {
			fmt.Printf("%-40s %-50s\n", info.Domain, info.Error.Error())
		}

		fmt.Println(strings.Repeat("=", 80))
	}

	// Summary
	fmt.Printf("\nSummary: Checked %d domain(s)", len(successResults)+len(errorResults))
	if len(successResults) > 0 && len(errorResults) > 0 {
		fmt.Printf(" (%d successful, %d errors)", len(successResults), len(errorResults))
	}
	fmt.Println()

	if hasExpired {
		fmt.Println("⚠️  Some certificates are EXPIRED!")
	}
	if hasWarning {
		fmt.Printf("⚠️  Some certificates will expire within %d days!\n", *threshold)
	}
	if hasUnexpectedError {
		fmt.Println("⚠️  Some domains had unexpected errors!")
	}

	// Exit with error code if there are expired, warning certificates, or unexpected errors
	if hasExpired || hasWarning || hasUnexpectedError {
		os.Exit(1)
	}
}

func printCertificateInfo(info *certchecker.CertificateInfo) {
	var statusColor string
	var resetColor = "\033[0m"

	switch info.Status {
	case certchecker.StatusOK:
		statusColor = "\033[32m" // Green
	case certchecker.StatusWarning:
		statusColor = "\033[33m" // Yellow
	case certchecker.StatusExpired:
		statusColor = "\033[31m" // Red
	case certchecker.StatusError:
		statusColor = "\033[31m" // Red
	}

	expiryStr := "N/A"
	if !info.ExpiryDate.IsZero() {
		expiryStr = info.ExpiryDate.Format("2006-01-02")
	}

	daysStr := fmt.Sprintf("%d", info.DaysRemaining)
	if info.Error != nil {
		daysStr = "ERROR"
		expiryStr = "ERROR"
	}

	fmt.Printf("%-40s %-20s %-15s %s%-10s%s\n",
		info.Domain,
		expiryStr,
		daysStr,
		statusColor,
		info.Status,
		resetColor,
	)

	if info.Error != nil {
		fmt.Printf("  └─ Error: %v\n", info.Error)
	}
}

// removeDuplicates removes duplicate domains from a slice
func removeDuplicates(domains []string) []string {
	seen := make(map[string]bool)
	result := []string{}

	for _, domain := range domains {
		if !seen[domain] {
			seen[domain] = true
			result = append(result, domain)
		}
	}

	return result
}

// parseIgnorePatterns parses a comma-separated list of error patterns to ignore
func parseIgnorePatterns(patterns string) []string {
	if patterns == "" {
		return []string{}
	}

	parts := strings.Split(patterns, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			result = append(result, strings.ToLower(trimmed))
		}
	}
	return result
}

// isIgnoredError checks if an error message matches any of the ignore patterns
func isIgnoredError(errorMsg string, patterns []string) bool {
	errorLower := strings.ToLower(errorMsg)
	for _, pattern := range patterns {
		if strings.Contains(errorLower, pattern) {
			return true
		}
	}
	return false
}
