package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"letsEncryptUpdateReminder/certchecker"
	"letsEncryptUpdateReminder/hetzner"
)

func main() {
	var (
		filePath          = flag.String("file", "domains.txt", "Path to the domain list file")
		port              = flag.Int("port", 443, "Port for TLS connection")
		threshold         = flag.Int("threshold", 30, "Warning threshold in days")
		useHetzner        = flag.Bool("hetzner", false, "Fetch domains from Hetzner DNS API")
		hetznerToken      = flag.String("hetzner-token", "", "Hetzner API token (or use HETZNER_API_TOKEN env var or /etc/hetzner-dns-token file)")
		ignoreErrors      = flag.String("ignore-errors", "", "Comma-separated list of error patterns to ignore (e.g., 'failed to verify certificate,unrecognized name')")
		hideErrors        = flag.Bool("hide-errors", false, "Hide all errors from output")
		noCache           = flag.Bool("no-cache", false, "Disable caching and force fresh check")
		excludeSubdomains = flag.Bool("exclude-subdomains", false, "Exclude subdomains (subdomains are included by default)")
		workers           = flag.Int("workers", 10, "Number of parallel workers for certificate checking")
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
		
		// Get domains with subdomains from Hetzner DNS records
		hetznerDomains, err := client.GetDomainsWithSubdomains()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error fetching domains from Hetzner: %v\n", err)
			os.Exit(1)
		}

		domains = append(domains, hetznerDomains...)
	}

	// Remove duplicates
	domains = removeDuplicates(domains)

	// Expand with subdomains by default (unless explicitly excluded or using Hetzner)
	// Note: If using Hetzner, subdomains are already included from DNS records
	if !*excludeSubdomains && !*useHetzner {
		domains = certchecker.ExpandDomainsWithSubdomains(domains)
		domains = removeDuplicates(domains)
	}

	if len(domains) == 0 {
		fmt.Fprintf(os.Stderr, "No domains found\n")
		os.Exit(1)
	}

	// Try to load from cache if not disabled
	var successResults []*certchecker.CertificateInfo
	var errorResults []*certchecker.CertificateInfo
	// Generate cache key including subdomain option to ensure correct caching
	cacheKey := generateCacheKey(domains, *port, *threshold, !*excludeSubdomains)
	cached := false

	if !*noCache {
		cachedResults, err := loadCache(cacheKey)
		if err == nil && cachedResults != nil {
			// Convert cached data back to CertificateInfo
			successResults = make([]*certchecker.CertificateInfo, len(cachedResults.SuccessResults))
			for i, cached := range cachedResults.SuccessResults {
				successResults[i] = convertFromCached(cached)
			}
			errorResults = make([]*certchecker.CertificateInfo, len(cachedResults.ErrorResults))
			for i, cached := range cachedResults.ErrorResults {
				errorResults[i] = convertFromCached(cached)
			}
			cached = true
		}
	}

	// If not cached, check certificates
	if !cached {
		successResults, errorResults = checkCertificatesParallel(domains, *port, *threshold, *workers, ignorePatterns, *hideErrors)

		// Save to cache
		if !*noCache {
			if err := saveCache(cacheKey, successResults, errorResults); err != nil {
				// Log error but don't fail the program
				fmt.Fprintf(os.Stderr, "Warning: Failed to save cache: %v\n", err)
			}
		}
	}

	// Sort success results by DaysRemaining (descending - longest first)
	sort.Slice(successResults, func(i, j int) bool {
		return successResults[i].DaysRemaining > successResults[j].DaysRemaining
	})

	// Determine status for exit code
	hasWarning := false
	hasExpired := false
	hasUnexpectedError := false
	for _, info := range successResults {
		if info.Status == certchecker.StatusExpired {
			hasExpired = true
		}
		if info.Status == certchecker.StatusWarning {
			hasWarning = true
		}
	}
	if len(errorResults) > 0 {
		hasUnexpectedError = true
	}

	// Print successful results first
	if len(successResults) > 0 {
		if cached {
			fmt.Println("Checking SSL certificates... (from cache)")
		} else {
			fmt.Println("Checking SSL certificates...")
		}
		fmt.Println(strings.Repeat("=", 90))
		fmt.Printf("%-45s %-20s %-15s %-10s %-15s\n", "Domain", "Expiry Date", "Days Remaining", "Status", "Wildcard")
		fmt.Println(strings.Repeat("-", 90))

		// Group and print results
		printGroupedResults(successResults)

		fmt.Println(strings.Repeat("=", 90))
	}

	// Print errors separately (only if not hiding errors)
	if len(errorResults) > 0 && !*hideErrors {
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
	totalChecked := len(successResults)
	if !*hideErrors {
		totalChecked += len(errorResults)
	}
	fmt.Printf("\nSummary: Checked %d domain(s)", totalChecked)
	if !*hideErrors && len(successResults) > 0 && len(errorResults) > 0 {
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

// extractBaseDomain extracts the base domain from a domain name
// e.g., "www.example.com" -> "example.com", "api.test.example.com" -> "example.com"
func extractBaseDomain(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) <= 2 {
		return domain // Already a base domain or too short
	}
	// Return last two parts (e.g., "example.com")
	return strings.Join(parts[len(parts)-2:], ".")
}

// printGroupedResults groups results by base domain and prints them with indentation
func printGroupedResults(results []*certchecker.CertificateInfo) {
	// Group results by base domain
	domainGroups := make(map[string][]*certchecker.CertificateInfo)
	var baseDomains []string
	baseDomainSet := make(map[string]bool)

	for _, info := range results {
		baseDomain := extractBaseDomain(info.Domain)
		if _, exists := domainGroups[baseDomain]; !exists {
			domainGroups[baseDomain] = make([]*certchecker.CertificateInfo, 0)
			if !baseDomainSet[baseDomain] {
				baseDomains = append(baseDomains, baseDomain)
				baseDomainSet[baseDomain] = true
			}
		}
		domainGroups[baseDomain] = append(domainGroups[baseDomain], info)
	}

	// Sort base domains by the best DaysRemaining in each group
	sort.Slice(baseDomains, func(i, j int) bool {
		iBest := getBestDaysRemaining(domainGroups[baseDomains[i]])
		jBest := getBestDaysRemaining(domainGroups[baseDomains[j]])
		return iBest > jBest
	})

	// Print grouped results
	for _, baseDomain := range baseDomains {
		group := domainGroups[baseDomain]
		// Sort group by DaysRemaining (descending)
		sort.Slice(group, func(i, j int) bool {
			return group[i].DaysRemaining > group[j].DaysRemaining
		})

		// Find base domain entry (exact match)
		var baseEntry *certchecker.CertificateInfo
		var subdomains []*certchecker.CertificateInfo

		for _, info := range group {
			if info.Domain == baseDomain {
				baseEntry = info
			} else {
				subdomains = append(subdomains, info)
			}
		}

		// Print base domain first (if exists)
		if baseEntry != nil {
			printCertificateInfo(baseEntry, false)
		} else if len(subdomains) > 0 {
			// If no exact base domain match, use first subdomain as "base"
			printCertificateInfo(subdomains[0], false)
			subdomains = subdomains[1:]
		}

		// Print subdomains indented
		for _, subdomain := range subdomains {
			printCertificateInfo(subdomain, true)
		}
	}
}

// getBestDaysRemaining returns the highest DaysRemaining value in a group
func getBestDaysRemaining(group []*certchecker.CertificateInfo) int {
	if len(group) == 0 {
		return 0
	}
	best := group[0].DaysRemaining
	for _, info := range group {
		if info.DaysRemaining > best {
			best = info.DaysRemaining
		}
	}
	return best
}

func printCertificateInfo(info *certchecker.CertificateInfo, indent bool) {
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

	wildcardStr := ""
	if info.IsWildcard {
		wildcardStr = fmt.Sprintf("*.%s", info.WildcardDomain)
	} else {
		wildcardStr = "No"
	}

	// Indent subdomains
	domainDisplay := info.Domain
	if indent {
		domainDisplay = "  └─ " + info.Domain
	}

	fmt.Printf("%-45s %-20s %-15s %s%-10s%s %-15s\n",
		domainDisplay,
		expiryStr,
		daysStr,
		statusColor,
		info.Status,
		resetColor,
		wildcardStr,
	)

	if info.Error != nil {
		indentPrefix := "      "
		if !indent {
			indentPrefix = "  "
		}
		fmt.Printf("%s└─ Error: %v\n", indentPrefix, info.Error)
	} else if info.IsWildcard && len(info.SubjectNames) > 0 {
		indentPrefix := "      "
		if !indent {
			indentPrefix = "  "
		}
		fmt.Printf("%s└─ Covers: %s\n", indentPrefix, strings.Join(info.SubjectNames, ", "))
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

// checkCertificatesParallel checks certificates in parallel using a worker pool
func checkCertificatesParallel(domains []string, port int, threshold int, workers int, ignorePatterns []string, hideErrors bool) ([]*certchecker.CertificateInfo, []*certchecker.CertificateInfo) {
	if workers < 1 {
		workers = 1
	}
	if workers > 50 {
		workers = 50 // Limit to prevent too many concurrent connections
	}

	total := len(domains)
	domainChan := make(chan string, total)
	resultChan := make(chan *certchecker.CertificateInfo, total)

	// Send all domains to channel
	for _, domain := range domains {
		domainChan <- domain
	}
	close(domainChan)

	// Progress tracking
	var progressMutex sync.Mutex
	completed := 0

	// Start workers
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for domain := range domainChan {
				info, err := certchecker.CheckCertificateWithThreshold(domain, port, threshold)
				if err != nil {
					info.Status = certchecker.StatusError
					info.Error = err
				}
				resultChan <- info

				// Update progress
				progressMutex.Lock()
				completed++
				current := completed
				progressMutex.Unlock()

				// Print progress (update every 10 or on completion)
				if current%10 == 0 || current == total {
					fmt.Fprintf(os.Stderr, "\rChecking certificates... %d/%d (%.1f%%)", current, total, float64(current)/float64(total)*100)
					if current == total {
						fmt.Fprintf(os.Stderr, "\n")
					}
				}
			}
		}()
	}

	// Wait for all workers to finish
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	// Collect results
	var successResults []*certchecker.CertificateInfo
	var errorResults []*certchecker.CertificateInfo
	var resultsMutex sync.Mutex

	for info := range resultChan {
		// Check if error should be ignored or hidden
		if info.Status == certchecker.StatusError && info.Error != nil {
			if isIgnoredError(info.Error.Error(), ignorePatterns) {
				// Mark as ignored, don't add to error results
				continue
			}
			// Only add to error results if not hiding errors
			if !hideErrors {
				resultsMutex.Lock()
				errorResults = append(errorResults, info)
				resultsMutex.Unlock()
			}
		} else {
			resultsMutex.Lock()
			successResults = append(successResults, info)
			resultsMutex.Unlock()
		}
	}

	return successResults, errorResults
}

// CacheData represents cached certificate check results
type CacheData struct {
	Timestamp      time.Time               `json:"timestamp"`
	SuccessResults []CachedCertificateInfo `json:"success_results"`
	ErrorResults   []CachedCertificateInfo `json:"error_results"`
}

// CachedCertificateInfo is a serializable version of CertificateInfo
type CachedCertificateInfo struct {
	Domain         string    `json:"domain"`
	ExpiryDate     time.Time `json:"expiry_date"`
	DaysRemaining  int       `json:"days_remaining"`
	Status         string    `json:"status"`
	Error          string    `json:"error,omitempty"`
	IsWildcard     bool      `json:"is_wildcard"`
	WildcardDomain string    `json:"wildcard_domain,omitempty"`
	SubjectNames   []string  `json:"subject_names,omitempty"`
}

// convertToCached converts CertificateInfo to CachedCertificateInfo
func convertToCached(info *certchecker.CertificateInfo) CachedCertificateInfo {
	cached := CachedCertificateInfo{
		Domain:         info.Domain,
		ExpiryDate:     info.ExpiryDate,
		DaysRemaining:  info.DaysRemaining,
		Status:         string(info.Status),
		IsWildcard:     info.IsWildcard,
		WildcardDomain: info.WildcardDomain,
		SubjectNames:   info.SubjectNames,
	}
	if info.Error != nil {
		cached.Error = info.Error.Error()
	}
	return cached
}

// convertFromCached converts CachedCertificateInfo back to CertificateInfo
func convertFromCached(cached CachedCertificateInfo) *certchecker.CertificateInfo {
	info := &certchecker.CertificateInfo{
		Domain:         cached.Domain,
		ExpiryDate:     cached.ExpiryDate,
		DaysRemaining:  cached.DaysRemaining,
		Status:         certchecker.Status(cached.Status),
		IsWildcard:     cached.IsWildcard,
		WildcardDomain: cached.WildcardDomain,
		SubjectNames:   cached.SubjectNames,
	}
	if cached.Error != "" {
		info.Error = fmt.Errorf("%s", cached.Error)
	}
	return info
}

const cacheDir = ".cache"
const cacheValidityHours = 24

// generateCacheKey creates a unique cache key based on domains, port, threshold, and subdomain option
func generateCacheKey(domains []string, port int, threshold int, includeSubdomains bool) string {
	// Create a hash-like key from sorted domains
	sortedDomains := make([]string, len(domains))
	copy(sortedDomains, domains)
	sort.Strings(sortedDomains)

	subdomainFlag := "0"
	if includeSubdomains {
		subdomainFlag = "1"
	}

	// Create key string
	key := fmt.Sprintf("%d_%d_%s_%s", port, threshold, subdomainFlag, strings.Join(sortedDomains, "_"))

	// Use SHA256 hash to avoid filename length issues
	hash := sha256.Sum256([]byte(key))
	return hex.EncodeToString(hash[:])
}

// getCachePath returns the path to the cache file
func getCachePath(cacheKey string) string {
	return filepath.Join(cacheDir, fmt.Sprintf("cert-check-%s.json", cacheKey))
}

// loadCache loads cached results if they exist and are still valid
func loadCache(cacheKey string) (*CacheData, error) {
	cachePath := getCachePath(cacheKey)

	data, err := os.ReadFile(cachePath)
	if err != nil {
		return nil, err
	}

	var cacheData CacheData
	if err := json.Unmarshal(data, &cacheData); err != nil {
		return nil, err
	}

	// Check if cache is still valid (within 24 hours)
	age := time.Since(cacheData.Timestamp)
	if age > cacheValidityHours*time.Hour {
		// Cache expired, remove file
		os.Remove(cachePath)
		return nil, fmt.Errorf("cache expired")
	}

	return &cacheData, nil
}

// saveCache saves results to cache
func saveCache(cacheKey string, successResults []*certchecker.CertificateInfo, errorResults []*certchecker.CertificateInfo) error {
	// Create cache directory if it doesn't exist
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		return err
	}

	// Convert to cached format
	cachedSuccess := make([]CachedCertificateInfo, len(successResults))
	for i, info := range successResults {
		cachedSuccess[i] = convertToCached(info)
	}
	cachedErrors := make([]CachedCertificateInfo, len(errorResults))
	for i, info := range errorResults {
		cachedErrors[i] = convertToCached(info)
	}

	cacheData := CacheData{
		Timestamp:      time.Now(),
		SuccessResults: cachedSuccess,
		ErrorResults:   cachedErrors,
	}

	data, err := json.Marshal(cacheData)
	if err != nil {
		return err
	}

	cachePath := getCachePath(cacheKey)
	return os.WriteFile(cachePath, data, 0644)
}
