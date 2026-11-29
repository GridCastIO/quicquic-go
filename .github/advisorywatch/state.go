package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var rfc3339StrictPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)$`)

const StateSchemaVersion = 1

// PublicError carries a fixed error class and optional HTTP status suitable
// for public logs, failure issues, and comments without echoing untrusted input.
type PublicError struct {
	Class      string
	HTTPStatus int
	Cause      error
}

func (e *PublicError) Error() string {
	if e == nil {
		return "internal_error"
	}
	if e.HTTPStatus > 0 {
		return fmt.Sprintf("%s (HTTP %d)", e.Class, e.HTTPStatus)
	}
	return e.Class
}

func (e *PublicError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func newPublicError(class string, cause error) error {
	return &PublicError{Class: class, Cause: cause}
}

func newPublicHTTPError(class string, status int) error {
	return &PublicError{Class: class, HTTPStatus: status}
}

// publicDiagnostic returns a strictly controlled public-safe summary of err.
func publicDiagnostic(err error) string {
	if err == nil {
		return ""
	}
	var pe *PublicError
	if errors.As(err, &pe) {
		return pe.Error()
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "state_missing"
	case errors.Is(err, context.DeadlineExceeded):
		return "request_timeout"
	case errors.Is(err, context.Canceled):
		return "request_canceled"
	default:
		return "internal_error"
	}
}

// WatchState is the durable, public-identifier-only snapshot persisted between
// monitoring runs on the dedicated state branch.
type WatchState struct {
	SchemaVersion      int                        `json:"schema_version"`
	LastCheckedAt      string                     `json:"last_checked_at"`
	LastChangedAt      string                     `json:"last_changed_at,omitempty"`
	UpstreamAdvisories map[string]AdvisoryRecord  `json:"upstream_advisories"`
	UpstreamReleases   map[string]ReleaseRecord   `json:"upstream_releases"`
	GoVulnEntries      map[string]GoVulnRecord    `json:"go_vuln_entries"`
	GoReleases         map[string]GoReleaseRecord `json:"go_releases"`
	GoSupportWindow    GoSupportWindowRecord      `json:"go_support_window"`
}

// AdvisoryRecord tracks public identifiers and modification markers for one
// published upstream quic-go GitHub security advisory.
type AdvisoryRecord struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id,omitempty"`
	PublishedAt string `json:"published_at"`
	UpdatedAt   string `json:"updated_at"`
	HTMLURL     string `json:"html_url"`
}

// ReleaseRecord tracks public identifiers and a digest of release notes for one
// published upstream quic-go release.
type ReleaseRecord struct {
	ID          int64  `json:"id"`
	TagName     string `json:"tag_name"`
	PublishedAt string `json:"published_at,omitempty"`
	Prerelease  bool   `json:"prerelease"`
	BodySHA256  string `json:"body_sha256"`
	HTMLURL     string `json:"html_url"`
}

func (r *ReleaseRecord) UnmarshalJSON(data []byte) error {
	type wire struct {
		ID          int64  `json:"id"`
		TagName     string `json:"tag_name"`
		PublishedAt string `json:"published_at"`
		Prerelease  *bool  `json:"prerelease"`
		BodySHA256  string `json:"body_sha256"`
		HTMLURL     string `json:"html_url"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var w wire
	if err := dec.Decode(&w); err != nil {
		return err
	}
	if w.Prerelease == nil {
		return errors.New("missing or null prerelease")
	}
	*r = ReleaseRecord{
		ID:          w.ID,
		TagName:     w.TagName,
		PublishedAt: w.PublishedAt,
		Prerelease:  *w.Prerelease,
		BodySHA256:  w.BodySHA256,
		HTMLURL:     w.HTMLURL,
	}
	return nil
}

// GoVulnRecord tracks one entry from vuln.go.dev/index/modules.json for a
// watched module path.
type GoVulnRecord struct {
	Module   string `json:"module"`
	ID       string `json:"id"`
	Modified string `json:"modified"`
	Fixed    string `json:"fixed,omitempty"`
}

// GoReleaseRecord tracks one Go toolchain release from go.dev/dl/?mode=json.
type GoReleaseRecord struct {
	Version   string `json:"version"`
	Stable    bool   `json:"stable"`
	IsFirstRC bool   `json:"is_first_rc,omitempty"`
}

func (r *GoReleaseRecord) UnmarshalJSON(data []byte) error {
	type wire struct {
		Version   string          `json:"version"`
		Stable    *bool           `json:"stable"`
		IsFirstRC json.RawMessage `json:"is_first_rc"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var w wire
	if err := dec.Decode(&w); err != nil {
		return err
	}
	if w.Stable == nil {
		return errors.New("missing or null stable")
	}
	var isFirstRC bool
	if len(w.IsFirstRC) > 0 {
		trimmed := bytes.TrimSpace(w.IsFirstRC)
		if bytes.Equal(trimmed, []byte("null")) {
			return errors.New("null is_first_rc")
		}
		if err := json.Unmarshal(trimmed, &isFirstRC); err != nil {
			return err
		}
	}
	*r = GoReleaseRecord{
		Version:   w.Version,
		Stable:    *w.Stable,
		IsFirstRC: isFirstRC,
	}
	return nil
}

// GoSupportWindowRecord records the two latest stable Go major families and any
// repository-supported Go families that have fallen outside that window.
type GoSupportWindowRecord struct {
	SupportedGoFamilies []string `json:"supported_go_families"`
	RepoFamilies        []string `json:"repo_families"`
	OutOfWindowFamilies []string `json:"out_of_window_families"`
}

// Validate checks that a WatchState obeys all v1 schema and consistency invariants.
func (s *WatchState) Validate() error {
	if s == nil {
		return newPublicError("state_invalid_schema", nil)
	}
	if s.SchemaVersion != StateSchemaVersion {
		return newPublicError("state_unsupported_schema_version", nil)
	}
	if !isValidRFC3339(s.LastCheckedAt) {
		return newPublicError("state_invalid_timestamp", nil)
	}
	if s.LastChangedAt != "" && !isValidRFC3339(s.LastChangedAt) {
		return newPublicError("state_invalid_timestamp", nil)
	}
	if s.UpstreamAdvisories == nil || s.UpstreamReleases == nil || s.GoVulnEntries == nil || s.GoReleases == nil {
		return newPublicError("state_missing_source_map", nil)
	}
	if len(s.UpstreamReleases) == 0 {
		return newPublicError("state_empty_releases", nil)
	}
	for k, adv := range s.UpstreamAdvisories {
		if k == "" || adv.GHSAID == "" || k != adv.GHSAID {
			return newPublicError("state_invalid_advisory_key", nil)
		}
		if !isPublicHTTPSURL(adv.HTMLURL) {
			return newPublicError("state_invalid_advisory_url", nil)
		}
		if !isValidRFC3339(adv.PublishedAt) || !isValidRFC3339(adv.UpdatedAt) {
			return newPublicError("state_invalid_advisory_timestamp", nil)
		}
	}
	for k, rel := range s.UpstreamReleases {
		if k == "" || rel.ID <= 0 || k != strconv.FormatInt(rel.ID, 10) || strings.TrimSpace(rel.TagName) == "" {
			return newPublicError("state_invalid_release_key", nil)
		}
		if !isPublicHTTPSURL(rel.HTMLURL) {
			return newPublicError("state_invalid_release_url", nil)
		}
		if !isHexSHA256(rel.BodySHA256) {
			return newPublicError("state_invalid_release_digest", nil)
		}
		if rel.PublishedAt != "" && !isValidRFC3339(rel.PublishedAt) {
			return newPublicError("state_invalid_release_timestamp", nil)
		}
	}
	for k, v := range s.GoVulnEntries {
		if k == "" || strings.TrimSpace(v.Module) == "" || strings.TrimSpace(v.ID) == "" || k != v.Module+"/"+v.ID {
			return newPublicError("state_invalid_vuln_key", nil)
		}
		if !isValidRFC3339(v.Modified) {
			return newPublicError("state_invalid_vuln_modified", nil)
		}
	}
	for k, gr := range s.GoReleases {
		if k == "" || gr.Version == "" || k != gr.Version {
			return newPublicError("state_invalid_go_release_key", nil)
		}
		parsed, ok := parseGoVersion(gr.Version)
		if !ok || parsed.major != 1 {
			return newPublicError("state_invalid_go_release_version", nil)
		}
		wantFirstRC := parsed.kind == "rc" && parsed.preNum == 1
		if gr.IsFirstRC != wantFirstRC {
			return newPublicError("state_invalid_go_release_rc_flag", nil)
		}
	}
	if err := validateSupportWindow(s.GoSupportWindow, s.GoReleases); err != nil {
		return err
	}
	return nil
}

func validateSupportWindow(w GoSupportWindowRecord, goReleases map[string]GoReleaseRecord) error {
	if w.SupportedGoFamilies == nil || w.RepoFamilies == nil || w.OutOfWindowFamilies == nil {
		return newPublicError("state_missing_support_window_array", nil)
	}
	if len(w.SupportedGoFamilies) != 2 {
		return newPublicError("state_invalid_supported_go_families", nil)
	}
	if len(w.RepoFamilies) == 0 {
		return newPublicError("state_invalid_repo_go_families", nil)
	}
	if !areCanonicalDistinctGoFamilies(w.SupportedGoFamilies) {
		return newPublicError("state_invalid_supported_go_families", nil)
	}
	if !areCanonicalDistinctGoFamilies(w.RepoFamilies) {
		return newPublicError("state_invalid_repo_go_families", nil)
	}
	if !areCanonicalDistinctGoFamilies(w.OutOfWindowFamilies) {
		return newPublicError("state_invalid_out_of_window_go_families", nil)
	}
	expectedSupported, ok := deriveSupportedGoFamilies(goReleases)
	if !ok {
		return newPublicError("state_insufficient_stable_go_releases", nil)
	}
	actualSupported := slices.Clone(w.SupportedGoFamilies)
	slices.SortFunc(actualSupported, compareGoFamilyDesc)
	if !slices.Equal(expectedSupported, actualSupported) {
		return newPublicError("state_contradictory_supported_go_families", nil)
	}
	expectedOut := computeOutOfWindowFamilies(expectedSupported, w.RepoFamilies)
	actualOut := slices.Clone(w.OutOfWindowFamilies)
	slices.SortFunc(actualOut, compareGoFamilyDesc)
	if !slices.Equal(expectedOut, actualOut) {
		return newPublicError("state_contradictory_support_window", nil)
	}
	return nil
}

func deriveSupportedGoFamilies(goReleases map[string]GoReleaseRecord) ([]string, bool) {
	stableMinors := make(map[int]struct{})
	for _, gr := range goReleases {
		if !gr.Stable {
			continue
		}
		parsed, ok := parseGoVersion(gr.Version)
		if !ok || parsed.major != 1 || parsed.kind != "stable" {
			continue
		}
		stableMinors[parsed.minor] = struct{}{}
	}
	if len(stableMinors) < 2 {
		return nil, false
	}
	minors := make([]int, 0, len(stableMinors))
	for m := range stableMinors {
		minors = append(minors, m)
	}
	slices.Sort(minors)
	return []string{
		fmt.Sprintf("go1.%d", minors[len(minors)-1]),
		fmt.Sprintf("go1.%d", minors[len(minors)-2]),
	}, true
}

func areCanonicalDistinctGoFamilies(families []string) bool {
	seen := make(map[string]struct{}, len(families))
	for _, fam := range families {
		if !isCanonicalGoFamily(fam) {
			return false
		}
		if _, dup := seen[fam]; dup {
			return false
		}
		seen[fam] = struct{}{}
	}
	return true
}

func isCanonicalGoFamily(fam string) bool {
	p, ok := parseGoVersion(fam)
	if !ok || p.major != 1 || p.kind != "stable" {
		return false
	}
	return fam == fmt.Sprintf("go1.%d", p.minor)
}

func isValidRFC3339(s string) bool {
	if !rfc3339StrictPattern.MatchString(s) {
		return false
	}
	_, err := time.Parse(time.RFC3339, s)
	return err == nil
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// LoadState reads and strictly validates a persisted WatchState JSON file.
// Missing, unreadable, malformed, or schema-mismatched state fails closed with
// a controlled public error class.
func LoadState(path string) (*WatchState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, newPublicError("state_missing", err)
		}
		return nil, newPublicError("state_unreadable", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, newPublicError("state_empty", nil)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var st WatchState
	if err := dec.Decode(&st); err != nil {
		return nil, newPublicError("state_invalid_json", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, newPublicError("state_trailing_data", nil)
	}
	if err := st.Validate(); err != nil {
		return nil, err
	}
	return &st, nil
}

// SaveState atomically persists a validated WatchState as canonical indented JSON.
func SaveState(path string, st *WatchState) error {
	if err := st.Validate(); err != nil {
		return err
	}
	normalized := *st
	normalized.GoSupportWindow.SupportedGoFamilies = slices.Clone(st.GoSupportWindow.SupportedGoFamilies)
	normalized.GoSupportWindow.RepoFamilies = slices.Clone(st.GoSupportWindow.RepoFamilies)
	normalized.GoSupportWindow.OutOfWindowFamilies = slices.Clone(st.GoSupportWindow.OutOfWindowFamilies)
	if normalized.GoSupportWindow.OutOfWindowFamilies == nil {
		normalized.GoSupportWindow.OutOfWindowFamilies = []string{}
	}

	raw, err := json.MarshalIndent(&normalized, "", "  ")
	if err != nil {
		return newPublicError("state_marshal_failed", err)
	}
	raw = append(raw, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return newPublicError("state_dir_create_failed", err)
	}
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return newPublicError("state_write_failed", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return newPublicError("state_write_failed", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return newPublicError("state_write_failed", err)
	}
	if err := tmp.Close(); err != nil {
		return newPublicError("state_write_failed", err)
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return newPublicError("state_write_failed", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return newPublicError("state_write_failed", err)
	}
	cleanup = false
	return nil
}
