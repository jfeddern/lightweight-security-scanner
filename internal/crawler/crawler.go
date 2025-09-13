// ABOUTME: Implements web crawler and endpoint discovery functionality.
// ABOUTME: Handles link extraction, form parsing, robots.txt analysis, and wordlist-based discovery.

package crawler

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"lightweight-security-scanner/pkg/models"
)

type Crawler struct {
	client     *http.Client
	baseURL    *url.URL
	visited    map[string]bool
	mutex      sync.Mutex
	maxDepth   int
	userAgent  string
	endpoints  []models.Endpoint
	verbose    bool
}

func NewCrawler(target string, timeout int, verbose bool) (*Crawler, error) {
	baseURL, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL: %v", err)
	}

	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	return &Crawler{
		client:    client,
		baseURL:   baseURL,
		visited:   make(map[string]bool),
		maxDepth:  2,
		userAgent: "SecurityScanner/1.0",
		endpoints: make([]models.Endpoint, 0),
		verbose:   verbose,
	}, nil
}

func (c *Crawler) Discover(wordlistPath string) ([]models.Endpoint, error) {
	if c.verbose {
		fmt.Printf("Starting discovery for %s\n", c.baseURL.String())
	}

	// Check robots.txt
	if err := c.checkRobotsTxt(); err != nil && c.verbose {
		fmt.Printf("Warning: Could not fetch robots.txt: %v\n", err)
	}

	// Crawl starting from base URL
	if err := c.crawlURL(c.baseURL.String(), 0); err != nil && c.verbose {
		fmt.Printf("Warning: Could not crawl base URL: %v\n", err)
	}

	// Directory brute-force if wordlist provided
	if wordlistPath != "" {
		if err := c.bruteForceDirectories(wordlistPath); err != nil && c.verbose {
			fmt.Printf("Warning: Directory brute-force failed: %v\n", err)
		}
	}

	if c.verbose {
		fmt.Printf("Discovery completed. Found %d endpoints.\n", len(c.endpoints))
	}

	return c.endpoints, nil
}

func (c *Crawler) checkRobotsTxt() error {
	robotsURL := fmt.Sprintf("%s://%s/robots.txt", c.baseURL.Scheme, c.baseURL.Host)
	
	req, err := http.NewRequest("GET", robotsURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("robots.txt not found (status: %d)", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	// Extract disallowed paths from robots.txt
	lines := strings.Split(string(body), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Disallow:") {
			path := strings.TrimSpace(strings.TrimPrefix(line, "Disallow:"))
			if path != "" && path != "/" {
				fullURL := fmt.Sprintf("%s://%s%s", c.baseURL.Scheme, c.baseURL.Host, path)
				c.addEndpoint(fullURL, "GET", nil, nil)
			}
		}
	}

	return nil
}

func (c *Crawler) crawlURL(targetURL string, depth int) error {
	if depth > c.maxDepth {
		return nil
	}

	c.mutex.Lock()
	if c.visited[targetURL] {
		c.mutex.Unlock()
		return nil
	}
	c.visited[targetURL] = true
	c.mutex.Unlock()

	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	// Add this endpoint
	c.addEndpoint(targetURL, "GET", nil, nil)

	// Only parse HTML responses
	contentType := resp.Header.Get("Content-Type")
	if !strings.Contains(contentType, "text/html") {
		return nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	// Extract links
	links := c.extractLinks(string(body))
	for _, link := range links {
		if c.isSameDomain(link) {
			c.crawlURL(link, depth+1)
		}
	}

	// Extract forms
	forms := c.extractForms(string(body), targetURL)
	for _, form := range forms {
		c.addEndpoint(form.Action, form.Method, nil, []models.Form{form})
	}

	return nil
}

func (c *Crawler) extractLinks(html string) []string {
	var links []string
	
	// Simple regex to extract href attributes
	linkRegex := regexp.MustCompile(`href=['"]([^'"]+)['"]`)
	matches := linkRegex.FindAllStringSubmatch(html, -1)
	
	for _, match := range matches {
		if len(match) > 1 {
			link := c.resolveURL(match[1])
			if link != "" {
				links = append(links, link)
			}
		}
	}
	
	return links
}

func (c *Crawler) extractForms(html, baseURL string) []models.Form {
	var forms []models.Form
	
	// Extract forms with simple regex patterns
	formRegex := regexp.MustCompile(`(?i)<form[^>]*>.*?</form>`)
	formMatches := formRegex.FindAllString(html, -1)
	
	for _, formHTML := range formMatches {
		form := models.Form{
			Action: c.extractFormAction(formHTML, baseURL),
			Method: c.extractFormMethod(formHTML),
			Fields: c.extractFormFields(formHTML),
		}
		forms = append(forms, form)
	}
	
	return forms
}

func (c *Crawler) extractFormAction(formHTML, baseURL string) string {
	actionRegex := regexp.MustCompile(`(?i)action=['"]([^'"]+)['"]`)
	matches := actionRegex.FindStringSubmatch(formHTML)
	
	if len(matches) > 1 {
		return c.resolveURL(matches[1])
	}
	
	return baseURL // Default to current page
}

func (c *Crawler) extractFormMethod(formHTML string) string {
	methodRegex := regexp.MustCompile(`(?i)method=['"]([^'"]+)['"]`)
	matches := methodRegex.FindStringSubmatch(formHTML)
	
	if len(matches) > 1 {
		return strings.ToUpper(matches[1])
	}
	
	return "GET" // Default method
}

func (c *Crawler) extractFormFields(formHTML string) map[string]string {
	fields := make(map[string]string)
	
	inputRegex := regexp.MustCompile(`(?i)<input[^>]*>`)
	inputs := inputRegex.FindAllString(formHTML, -1)
	
	for _, input := range inputs {
		name := c.extractAttribute(input, "name")
		inputType := c.extractAttribute(input, "type")
		if name != "" {
			fields[name] = inputType
		}
	}
	
	return fields
}

func (c *Crawler) extractAttribute(tag, attr string) string {
	attrRegex := regexp.MustCompile(fmt.Sprintf(`(?i)%s=['"]([^'"]+)['"]`, attr))
	matches := attrRegex.FindStringSubmatch(tag)
	
	if len(matches) > 1 {
		return matches[1]
	}
	
	return ""
}

func (c *Crawler) resolveURL(href string) string {
	if href == "" || href == "#" {
		return ""
	}
	
	// Handle absolute URLs
	if strings.HasPrefix(href, "http://") || strings.HasPrefix(href, "https://") {
		return href
	}
	
	// Handle protocol-relative URLs
	if strings.HasPrefix(href, "//") {
		return c.baseURL.Scheme + ":" + href
	}
	
	// Handle absolute paths
	if strings.HasPrefix(href, "/") {
		return fmt.Sprintf("%s://%s%s", c.baseURL.Scheme, c.baseURL.Host, href)
	}
	
	// Handle relative paths
	basePath := c.baseURL.Path
	if basePath == "" || !strings.HasSuffix(basePath, "/") {
		basePath = "/"
	}
	return fmt.Sprintf("%s://%s%s%s", c.baseURL.Scheme, c.baseURL.Host, basePath, href)
}

func (c *Crawler) isSameDomain(targetURL string) bool {
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return false
	}
	return parsedURL.Host == c.baseURL.Host
}

func (c *Crawler) bruteForceDirectories(wordlistPath string) error {
	if c.verbose {
		fmt.Printf("Starting directory brute-force with wordlist: %s\n", wordlistPath)
	}

	file, err := os.Open(wordlistPath)
	if err != nil {
		return fmt.Errorf("could not open wordlist: %v", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10) // Limit concurrent requests

	for scanner.Scan() {
		word := strings.TrimSpace(scanner.Text())
		if word == "" || strings.HasPrefix(word, "#") {
			continue
		}

		wg.Add(1)
		go func(w string) {
			defer wg.Done()
			sem <- struct{}{} // Acquire semaphore
			defer func() { <-sem }() // Release semaphore

			testURL := fmt.Sprintf("%s://%s/%s", c.baseURL.Scheme, c.baseURL.Host, w)
			if c.testURL(testURL) {
				c.addEndpoint(testURL, "GET", nil, nil)
				if c.verbose {
					fmt.Printf("Found: %s\n", testURL)
				}
			}
		}(word)
	}

	wg.Wait()
	return scanner.Err()
}

func (c *Crawler) testURL(testURL string) bool {
	req, err := http.NewRequest("GET", testURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	// Consider 200, 401, 403 as "interesting" responses
	return resp.StatusCode == 200 || resp.StatusCode == 401 || resp.StatusCode == 403
}

func (c *Crawler) addEndpoint(url, method string, params map[string]string, forms []models.Form) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	endpoint := models.Endpoint{
		URL:    url,
		Method: method,
		Params: params,
		Forms:  forms,
	}

	c.endpoints = append(c.endpoints, endpoint)
}