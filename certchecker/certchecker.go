package certchecker

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"
)

// Status represents the certificate status
type Status string

const (
	StatusOK       Status = "OK"
	StatusWarning  Status = "WARNING"
	StatusExpired  Status = "EXPIRED"
	StatusError    Status = "ERROR"
)

// CertificateInfo contains information about a certificate
type CertificateInfo struct {
	Domain         string
	ExpiryDate     time.Time
	DaysRemaining  int
	Status         Status
	Error          error
	IsWildcard     bool
	WildcardDomain string   // The base domain covered by wildcard (e.g., "example.com" for "*.example.com")
	SubjectNames   []string // All DNS names in the certificate (SAN)
}

// CheckCertificate checks the SSL certificate for a given domain and port
func CheckCertificate(domain string, port int) (*CertificateInfo, error) {
	info := &CertificateInfo{
		Domain: domain,
	}

	// Create TLS connection
	conn, err := tls.Dial("tcp", fmt.Sprintf("%s:%d", domain, port), &tls.Config{
		InsecureSkipVerify: false,
	})
	if err != nil {
		info.Status = StatusError
		info.Error = err
		return info, err
	}
	defer conn.Close()

	// Get the certificate chain
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		err := fmt.Errorf("no certificates found")
		info.Status = StatusError
		info.Error = err
		return info, err
	}

	// Get the first certificate (leaf certificate)
	cert := state.PeerCertificates[0]
	info.ExpiryDate = cert.NotAfter
	info.DaysRemaining = calculateDaysRemaining(cert.NotAfter)

	// Extract certificate information
	info.SubjectNames = extractSubjectNames(cert)
	info.IsWildcard, info.WildcardDomain = detectWildcard(cert, domain)

	return info, nil
}

// CheckCertificateWithThreshold checks the certificate and determines status based on threshold
func CheckCertificateWithThreshold(domain string, port int, thresholdDays int) (*CertificateInfo, error) {
	info, err := CheckCertificate(domain, port)
	if err != nil {
		return info, err
	}

	info.Status = determineStatus(info.DaysRemaining, thresholdDays)
	return info, nil
}

// calculateDaysRemaining calculates the number of days until certificate expiry
func calculateDaysRemaining(expiryDate time.Time) int {
	now := time.Now()
	diff := expiryDate.Sub(now)
	return int(diff.Hours() / 24)
}

// determineStatus determines the certificate status based on days remaining and threshold
func determineStatus(daysRemaining int, thresholdDays int) Status {
	if daysRemaining < 0 {
		return StatusExpired
	}
	if daysRemaining <= thresholdDays {
		return StatusWarning
	}
	return StatusOK
}

// ParseDomainList parses a domain list from a string (one domain per line)
// Ignores empty lines, comments (lines starting with #), and trims whitespace
func ParseDomainList(content string) []string {
	lines := strings.Split(content, "\n")
	var domains []string

	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		domains = append(domains, line)
	}

	return domains
}

// extractSubjectNames extracts all DNS names from the certificate (SAN and CN)
func extractSubjectNames(cert *x509.Certificate) []string {
	names := make([]string, 0)
	
	// Add Subject Alternative Names (SAN)
	names = append(names, cert.DNSNames...)
	
	// Add Common Name if not already in DNSNames
	if cert.Subject.CommonName != "" {
		found := false
		for _, dnsName := range cert.DNSNames {
			if dnsName == cert.Subject.CommonName {
				found = true
				break
			}
		}
		if !found {
			names = append(names, cert.Subject.CommonName)
		}
	}
	
	return names
}

// detectWildcard checks if the certificate is a wildcard certificate
// Returns (isWildcard, baseDomain)
func detectWildcard(cert *x509.Certificate, requestedDomain string) (bool, string) {
	// Check DNS names for wildcard pattern
	for _, dnsName := range cert.DNSNames {
		if strings.HasPrefix(dnsName, "*.") {
			// Extract base domain (e.g., "example.com" from "*.example.com")
			baseDomain := strings.TrimPrefix(dnsName, "*.")
			return true, baseDomain
		}
	}
	
	// Check Common Name for wildcard pattern
	if strings.HasPrefix(cert.Subject.CommonName, "*.") {
		baseDomain := strings.TrimPrefix(cert.Subject.CommonName, "*.")
		return true, baseDomain
	}
	
	return false, ""
}

// ExpandDomainsWithSubdomains expands a list of domains with common subdomains
func ExpandDomainsWithSubdomains(domains []string) []string {
	commonSubdomains := []string{"www", "api", "mail", "ftp", "blog", "shop", "admin", "test", "dev", "staging", "prod", "app", "cdn", "static", "assets", "media", "images", "img", "js", "css", "docs", "help", "support", "forum", "wiki", "status", "monitor", "monitoring", "grafana", "prometheus", "kibana", "elastic", "log", "logs"}
	
	expanded := make([]string, 0)
	seen := make(map[string]bool)
	
	for _, domain := range domains {
		// Add original domain
		if !seen[domain] {
			expanded = append(expanded, domain)
			seen[domain] = true
		}
		
		// Extract base domain (remove www. if present)
		baseDomain := domain
		if strings.HasPrefix(domain, "www.") {
			baseDomain = strings.TrimPrefix(domain, "www.")
		}
		
		// Add common subdomains
		for _, subdomain := range commonSubdomains {
			subdomainDomain := fmt.Sprintf("%s.%s", subdomain, baseDomain)
			if !seen[subdomainDomain] {
				expanded = append(expanded, subdomainDomain)
				seen[subdomainDomain] = true
			}
		}
	}
	
	return expanded
}



