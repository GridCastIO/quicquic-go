package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	defaultGitHubAPIBase = "https://api.github.com"
	defaultGoVulnBase    = "https://vuln.go.dev"
	defaultGoDLBase      = "https://go.dev"
	defaultUpstreamOwner = "quic-go"
	defaultUpstreamRepo  = "quic-go"
	defaultMaxBodyBytes  = 32 << 20 // 32 MiB; live feeds are ~0.6-2.3 MiB.
	defaultMaxPages      = 25
	userAgent            = "quicquic-go-advisorywatch/1"
)

var defaultWatchedGoVulnModules = []string{
	"github.com/quic-go/quic-go",
	"stdlib",
	"toolchain",
}

// Fetcher polls the four authoritative public upstream feeds.
type Fetcher struct {
	Client         *http.Client
	GitHubAPIBase  string
	GoVulnBase     string
	GoDLBase       string
	GitHubToken    string
	UpstreamOwner  string
	UpstreamRepo   string
	WatchedModules []string
	MaxBodyBytes   int64
	MaxPages       int
}

// NewFetcher constructs a Fetcher with production defaults and bounded timeouts.
func NewFetcher(githubToken string) *Fetcher {
	return &Fetcher{
		Client:         &http.Client{Timeout: 30 * time.Second},
		GitHubAPIBase:  defaultGitHubAPIBase,
		GoVulnBase:     defaultGoVulnBase,
		GoDLBase:       defaultGoDLBase,
		GitHubToken:    githubToken,
		UpstreamOwner:  defaultUpstreamOwner,
		UpstreamRepo:   defaultUpstreamRepo,
		WatchedModules: slices.Clone(defaultWatchedGoVulnModules),
		MaxBodyBytes:   defaultMaxBodyBytes,
		MaxPages:       defaultMaxPages,
	}
}

func (f *Fetcher) maxBodyBytes() int64 {
	if f.MaxBodyBytes > 0 {
		return f.MaxBodyBytes
	}
	return defaultMaxBodyBytes
}

func (f *Fetcher) maxPages() int {
	if f.MaxPages > 0 {
		return f.MaxPages
	}
	return defaultMaxPages
}

func (f *Fetcher) httpClient() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (f *Fetcher) getJSON(ctx context.Context, sourceClass, targetURL string, useGitHubHeaders bool, out any) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, newPublicError(sourceClass+"_request_build_failed", err)
	}
	req.Header.Set("User-Agent", userAgent)
	if useGitHubHeaders {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if f.GitHubToken != "" {
			req.Header.Set("Authorization", "Bearer "+f.GitHubToken)
		}
	} else {
		req.Header.Set("Accept", "application/json")
	}

	resp, err := f.httpClient().Do(req)
	if err != nil {
		return nil, newPublicError(sourceClass+"_http_request_failed", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, newPublicHTTPError(sourceClass+"_http_error", resp.StatusCode)
	}

	limit := f.maxBodyBytes()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, newPublicError(sourceClass+"_read_failed", err)
	}
	if int64(len(data)) > limit {
		return nil, newPublicError(sourceClass+"_response_too_large", nil)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return nil, newPublicError(sourceClass+"_invalid_json", err)
	}
	return resp.Header, nil
}

// FetchSnapshot polls all four upstream sources and evaluates the Go support window.
func (f *Fetcher) FetchSnapshot(ctx context.Context, now time.Time, goModPath string) (*WatchState, error) {
	repoFamilies, err := ReadRepoGoFamilies(goModPath)
	if err != nil {
		return nil, err
	}
	advisories, err := f.FetchUpstreamAdvisories(ctx)
	if err != nil {
		return nil, err
	}
	releases, err := f.FetchUpstreamReleases(ctx)
	if err != nil {
		return nil, err
	}
	vulns, err := f.FetchGoVulnEntries(ctx)
	if err != nil {
		return nil, err
	}
	goReleases, supportedFamilies, err := f.FetchGoReleases(ctx)
	if err != nil {
		return nil, err
	}
	outOfWindow := computeOutOfWindowFamilies(supportedFamilies, repoFamilies)

	st := &WatchState{
		SchemaVersion:      StateSchemaVersion,
		LastCheckedAt:      now.UTC().Format(time.RFC3339),
		UpstreamAdvisories: advisories,
		UpstreamReleases:   releases,
		GoVulnEntries:      vulns,
		GoReleases:         goReleases,
		GoSupportWindow: GoSupportWindowRecord{
			SupportedGoFamilies: supportedFamilies,
			RepoFamilies:        repoFamilies,
			OutOfWindowFamilies: outOfWindow,
		},
	}
	if err := st.Validate(); err != nil {
		return nil, err
	}
	return st, nil
}

type githubAdvisoryResponse struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id"`
	State       string `json:"state"`
	PublishedAt string `json:"published_at"`
	UpdatedAt   string `json:"updated_at"`
	HTMLURL     string `json:"html_url"`
}

// FetchUpstreamAdvisories fetches only affirmatively published security
// advisories for the upstream repository.
func (f *Fetcher) FetchUpstreamAdvisories(ctx context.Context) (map[string]AdvisoryRecord, error) {
	base := strings.TrimRight(f.GitHubAPIBase, "/")
	nextURL := fmt.Sprintf("%s/repos/%s/%s/security-advisories?state=published&per_page=100",
		base, url.PathEscape(f.UpstreamOwner), url.PathEscape(f.UpstreamRepo))
	result := make(map[string]AdvisoryRecord)

	for page := 0; nextURL != ""; page++ {
		if page >= f.maxPages() {
			return nil, newPublicError("upstream_advisories_pagination_limit", nil)
		}
		var items []githubAdvisoryResponse
		hdr, err := f.getJSON(ctx, "upstream_advisories", nextURL, true, &items)
		if err != nil {
			return nil, err
		}
		if items == nil {
			return nil, newPublicError("upstream_advisories_null_page", nil)
		}
		for _, item := range items {
			// Require affirmative publication before reading or retaining any field.
			if strings.TrimSpace(item.State) != "published" || !isValidRFC3339(strings.TrimSpace(item.PublishedAt)) {
				return nil, newPublicError("upstream_advisories_not_published", nil)
			}
			id := strings.TrimSpace(item.GHSAID)
			if id == "" {
				return nil, newPublicError("upstream_advisories_missing_id", nil)
			}
			publishedAt := strings.TrimSpace(item.PublishedAt)
			updatedAt := strings.TrimSpace(item.UpdatedAt)
			if !isValidRFC3339(updatedAt) {
				return nil, newPublicError("upstream_advisories_invalid_timestamp", nil)
			}
			htmlURL := strings.TrimSpace(item.HTMLURL)
			if htmlURL == "" {
				htmlURL = fmt.Sprintf("https://github.com/%s/%s/security/advisories/%s", f.UpstreamOwner, f.UpstreamRepo, id)
			}
			if !isPublicHTTPSURL(htmlURL) {
				return nil, newPublicError("upstream_advisories_invalid_url", nil)
			}
			result[id] = AdvisoryRecord{
				GHSAID:      id,
				CVEID:       strings.TrimSpace(item.CVEID),
				PublishedAt: publishedAt,
				UpdatedAt:   updatedAt,
				HTMLURL:     htmlURL,
			}
		}
		next, err := parseSameOriginNextLink(base, hdr.Get("Link"))
		if err != nil {
			return nil, newPublicError("upstream_advisories_invalid_link", err)
		}
		nextURL = next
	}
	return result, nil
}

type githubReleaseResponse struct {
	ID          int64  `json:"id"`
	TagName     string `json:"tag_name"`
	PublishedAt string `json:"published_at"`
	Prerelease  bool   `json:"prerelease"`
	Draft       bool   `json:"draft"`
	Body        string `json:"body"`
	HTMLURL     string `json:"html_url"`
}

// FetchUpstreamReleases fetches published (non-draft) releases for the upstream repository.
func (f *Fetcher) FetchUpstreamReleases(ctx context.Context) (map[string]ReleaseRecord, error) {
	base := strings.TrimRight(f.GitHubAPIBase, "/")
	nextURL := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=100", base, url.PathEscape(f.UpstreamOwner), url.PathEscape(f.UpstreamRepo))
	result := make(map[string]ReleaseRecord)

	for page := 0; nextURL != ""; page++ {
		if page >= f.maxPages() {
			return nil, newPublicError("upstream_releases_pagination_limit", nil)
		}
		var items []githubReleaseResponse
		hdr, err := f.getJSON(ctx, "upstream_releases", nextURL, true, &items)
		if err != nil {
			return nil, err
		}
		if items == nil {
			return nil, newPublicError("upstream_releases_null_page", nil)
		}
		for _, item := range items {
			if item.Draft {
				continue
			}
			tag := strings.TrimSpace(item.TagName)
			if item.ID <= 0 || tag == "" {
				return nil, newPublicError("upstream_releases_invalid_entry", nil)
			}
			publishedAt := strings.TrimSpace(item.PublishedAt)
			if publishedAt != "" && !isValidRFC3339(publishedAt) {
				return nil, newPublicError("upstream_releases_invalid_timestamp", nil)
			}
			htmlURL := strings.TrimSpace(item.HTMLURL)
			if htmlURL == "" {
				htmlURL = fmt.Sprintf("https://github.com/%s/%s/releases/tag/%s", f.UpstreamOwner, f.UpstreamRepo, url.PathEscape(tag))
			}
			if !isPublicHTTPSURL(htmlURL) {
				return nil, newPublicError("upstream_releases_invalid_url", nil)
			}
			sum := sha256.Sum256([]byte(item.Body))
			key := strconv.FormatInt(item.ID, 10)
			result[key] = ReleaseRecord{
				ID:          item.ID,
				TagName:     tag,
				PublishedAt: publishedAt,
				Prerelease:  item.Prerelease,
				BodySHA256:  hex.EncodeToString(sum[:]),
				HTMLURL:     htmlURL,
			}
		}
		next, err := parseSameOriginNextLink(base, hdr.Get("Link"))
		if err != nil {
			return nil, newPublicError("upstream_releases_invalid_link", err)
		}
		nextURL = next
	}
	if len(result) == 0 {
		return nil, newPublicError("upstream_releases_empty", nil)
	}
	return result, nil
}

type vulnModuleEntry struct {
	Path  string `json:"path"`
	Vulns []struct {
		ID       string `json:"id"`
		Modified string `json:"modified"`
		Fixed    string `json:"fixed"`
	} `json:"vulns"`
}

// FetchGoVulnEntries polls vuln.go.dev/index/modules.json for all watched modules.
func (f *Fetcher) FetchGoVulnEntries(ctx context.Context) (map[string]GoVulnRecord, error) {
	base := strings.TrimRight(f.GoVulnBase, "/")
	targetURL := base + "/index/modules.json"
	var modules []vulnModuleEntry
	if _, err := f.getJSON(ctx, "go_vuln_db", targetURL, false, &modules); err != nil {
		return nil, err
	}
	if modules == nil {
		return nil, newPublicError("go_vuln_db_null_index", nil)
	}

	watched := make(map[string]bool, len(f.WatchedModules))
	for _, m := range f.WatchedModules {
		watched[m] = false
	}

	result := make(map[string]GoVulnRecord)
	for _, mod := range modules {
		if _, ok := watched[mod.Path]; !ok {
			continue
		}
		if mod.Vulns == nil {
			return nil, newPublicError("go_vuln_db_null_vulns", nil)
		}
		watched[mod.Path] = true
		for _, v := range mod.Vulns {
			id := strings.TrimSpace(v.ID)
			modTime := strings.TrimSpace(v.Modified)
			if id == "" || !isValidRFC3339(modTime) {
				return nil, newPublicError("go_vuln_db_invalid_entry", nil)
			}
			key := mod.Path + "/" + id
			result[key] = GoVulnRecord{
				Module:   mod.Path,
				ID:       id,
				Modified: modTime,
				Fixed:    strings.TrimSpace(v.Fixed),
			}
		}
	}

	for _, modPath := range f.WatchedModules {
		if !watched[modPath] {
			return nil, newPublicError("go_vuln_db_missing_watched_module", nil)
		}
	}
	return result, nil
}

type goDLReleaseResponse struct {
	Version string `json:"version"`
	Stable  *bool  `json:"stable"`
}

// FetchGoReleases polls go.dev/dl/?mode=json&include=all, returning all parsed Go 1.x
// releases and the two latest stable Go major families (newest first).
func (f *Fetcher) FetchGoReleases(ctx context.Context) (map[string]GoReleaseRecord, []string, error) {
	base := strings.TrimRight(f.GoDLBase, "/")
	targetURL := base + "/dl/?mode=json&include=all"
	var items []goDLReleaseResponse
	if _, err := f.getJSON(ctx, "go_releases", targetURL, false, &items); err != nil {
		return nil, nil, err
	}
	if items == nil {
		return nil, nil, newPublicError("go_releases_null_feed", nil)
	}

	result := make(map[string]GoReleaseRecord)
	stableMinors := make(map[int]struct{})
	for _, item := range items {
		ver := strings.TrimSpace(item.Version)
		if ver == "" {
			continue
		}
		parsed, ok := parseGoVersion(ver)
		if !ok || parsed.major != 1 {
			continue
		}
		if item.Stable == nil {
			return nil, nil, newPublicError("go_releases_missing_stable", nil)
		}
		stable := *item.Stable
		result[ver] = GoReleaseRecord{
			Version:   ver,
			Stable:    stable,
			IsFirstRC: parsed.kind == "rc" && parsed.preNum == 1,
		}
		if stable && parsed.kind == "stable" {
			stableMinors[parsed.minor] = struct{}{}
		}
	}
	if len(stableMinors) < 2 {
		return nil, nil, newPublicError("go_releases_insufficient_stable_families", nil)
	}

	minors := make([]int, 0, len(stableMinors))
	for m := range stableMinors {
		minors = append(minors, m)
	}
	slices.Sort(minors)
	latest := minors[len(minors)-1]
	prev := minors[len(minors)-2]
	supportedFamilies := []string{
		fmt.Sprintf("go1.%d", latest),
		fmt.Sprintf("go1.%d", prev),
	}
	return result, supportedFamilies, nil
}

type parsedGoVersion struct {
	major  int
	minor  int
	patch  int
	kind   string // "stable", "rc", "beta"
	preNum int
}

// parseGoVersion parses canonical Go release tags like "go1.27.4", "go1.27",
// "go1.28rc1", and "go1.28beta1".
func parseGoVersion(v string) (parsedGoVersion, bool) {
	if !strings.HasPrefix(v, "go") {
		return parsedGoVersion{}, false
	}
	rest := strings.TrimPrefix(v, "go")
	dot := strings.IndexByte(rest, '.')
	if dot <= 0 {
		return parsedGoVersion{}, false
	}
	major, err := strconv.Atoi(rest[:dot])
	if err != nil || major <= 0 {
		return parsedGoVersion{}, false
	}
	afterMajor := rest[dot+1:]

	for _, kind := range []string{"rc", "beta"} {
		if idx := strings.Index(afterMajor, kind); idx > 0 {
			minorPart := afterMajor[:idx]
			minorPart = strings.TrimSuffix(minorPart, ".0")
			minor, err1 := strconv.Atoi(minorPart)
			preNum, err2 := strconv.Atoi(afterMajor[idx+len(kind):])
			if err1 != nil || err2 != nil || minor < 0 || preNum <= 0 {
				return parsedGoVersion{}, false
			}
			return parsedGoVersion{major: major, minor: minor, kind: kind, preNum: preNum}, true
		}
	}

	parts := strings.Split(afterMajor, ".")
	if len(parts) > 2 {
		return parsedGoVersion{}, false
	}
	minor, err := strconv.Atoi(parts[0])
	if err != nil || minor < 0 {
		return parsedGoVersion{}, false
	}
	patch := 0
	if len(parts) == 2 {
		patch, err = strconv.Atoi(parts[1])
		if err != nil || patch < 0 {
			return parsedGoVersion{}, false
		}
	}
	return parsedGoVersion{major: major, minor: minor, patch: patch, kind: "stable"}, true
}

// ReadRepoGoFamilies extracts the declared Go 1.x major families from go.mod's
// `go` and `toolchain` directives.
func ReadRepoGoFamilies(goModPath string) ([]string, error) {
	f, err := os.Open(goModPath)
	if err != nil {
		return nil, newPublicError("go_mod_unreadable", err)
	}
	defer f.Close()

	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		var ver string
		switch fields[0] {
		case "go":
			ver = "go" + fields[1]
		case "toolchain":
			if fields[1] == "default" || fields[1] == "local" {
				continue
			}
			ver = fields[1]
		default:
			continue
		}
		parsed, ok := parseGoVersion(ver)
		if !ok || parsed.major != 1 {
			return nil, newPublicError("go_mod_invalid_version", nil)
		}
		fam := fmt.Sprintf("go1.%d", parsed.minor)
		seen[fam] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return nil, newPublicError("go_mod_read_failed", err)
	}
	if len(seen) == 0 {
		return nil, newPublicError("go_mod_missing_go_directive", nil)
	}

	families := make([]string, 0, len(seen))
	for fam := range seen {
		families = append(families, fam)
	}
	slices.SortFunc(families, compareGoFamilyDesc)
	return families, nil
}

func compareGoFamilyDesc(a, b string) int {
	pa, okA := parseGoVersion(a)
	pb, okB := parseGoVersion(b)
	if okA && okB {
		if pa.major != pb.major {
			return pb.major - pa.major
		}
		return pb.minor - pa.minor
	}
	return strings.Compare(b, a)
}

func computeOutOfWindowFamilies(supportedFamilies, repoFamilies []string) []string {
	oldestMinor := -1
	for _, fam := range supportedFamilies {
		p, ok := parseGoVersion(fam)
		if !ok || p.major != 1 {
			continue
		}
		if oldestMinor < 0 || p.minor < oldestMinor {
			oldestMinor = p.minor
		}
	}
	out := make([]string, 0)
	if oldestMinor < 0 {
		return out
	}
	for _, fam := range repoFamilies {
		p, ok := parseGoVersion(fam)
		if ok && p.major == 1 && p.minor < oldestMinor {
			out = append(out, fam)
		}
	}
	slices.SortFunc(out, compareGoFamilyDesc)
	return out
}

// parseSameOriginNextLink extracts rel="next" from an RFC 5988 Link header and
// enforces that the next URL has the exact same scheme and host as baseURL so
// credentials cannot be redirected cross-origin.
func parseSameOriginNextLink(baseURL, linkHeader string) (string, error) {
	if strings.TrimSpace(linkHeader) == "" {
		return "", nil
	}
	baseParsed, err := url.Parse(baseURL)
	if err != nil {
		return "", newPublicError("invalid_base_url", err)
	}
	for _, part := range strings.Split(linkHeader, ",") {
		segments := strings.Split(strings.TrimSpace(part), ";")
		if len(segments) < 2 {
			continue
		}
		rawTarget := strings.TrimSpace(segments[0])
		if !strings.HasPrefix(rawTarget, "<") || !strings.HasSuffix(rawTarget, ">") {
			continue
		}
		isNext := false
		for _, param := range segments[1:] {
			if strings.TrimSpace(param) == `rel="next"` {
				isNext = true
				break
			}
		}
		if !isNext {
			continue
		}
		nextStr := strings.TrimSuffix(strings.TrimPrefix(rawTarget, "<"), ">")
		nextParsed, err := url.Parse(nextStr)
		if err != nil {
			return "", newPublicError("invalid_link_url", err)
		}
		if nextParsed.Scheme != baseParsed.Scheme || !strings.EqualFold(nextParsed.Host, baseParsed.Host) {
			return "", newPublicError("cross_origin_link_rejected", nil)
		}
		return nextStr, nil
	}
	return "", nil
}

func isPublicHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != ""
}
