package certchecker

import (
	"crypto/tls"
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
	Domain        string
	ExpiryDate    time.Time
	DaysRemaining int
	Status        Status
	Error         error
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



