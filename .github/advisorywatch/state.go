package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const StateSchemaVersion = 1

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
// upstream quic-go GitHub security advisory.
type AdvisoryRecord struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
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

// GoSupportWindowRecord records the two latest stable Go major families and any
// repository-supported Go families that have fallen outside that window.
type GoSupportWindowRecord struct {
	SupportedGoFamilies []string `json:"supported_go_families"`
	RepoFamilies        []string `json:"repo_families"`
	OutOfWindowFamilies []string `json:"out_of_window_families"`
}

// Validate checks that a WatchState obeys the v1 schema contract.
func (s *WatchState) Validate() error {
	if s == nil {
		return errors.New("advisorywatch: watch state is nil")
	}
	if s.SchemaVersion != StateSchemaVersion {
		return fmt.Errorf("advisorywatch: unsupported state schema_version %d (want %d)", s.SchemaVersion, StateSchemaVersion)
	}
	if strings.TrimSpace(s.LastCheckedAt) == "" {
		return errors.New("advisorywatch: watch state missing last_checked_at")
	}
	if s.UpstreamAdvisories == nil || s.UpstreamReleases == nil || s.GoVulnEntries == nil || s.GoReleases == nil {
		return errors.New("advisorywatch: watch state missing one or more required source maps")
	}
	if len(s.GoSupportWindow.SupportedGoFamilies) < 2 {
		return fmt.Errorf("advisorywatch: watch state must record at least 2 supported Go families, got %d", len(s.GoSupportWindow.SupportedGoFamilies))
	}
	if len(s.GoSupportWindow.RepoFamilies) == 0 {
		return errors.New("advisorywatch: watch state must record at least 1 repository Go family")
	}
	for k, adv := range s.UpstreamAdvisories {
		if k == "" || adv.GHSAID == "" || k != adv.GHSAID {
			return fmt.Errorf("advisorywatch: invalid advisory key/id %q/%q", k, adv.GHSAID)
		}
	}
	for k, rel := range s.UpstreamReleases {
		if k == "" || rel.ID <= 0 || rel.TagName == "" {
			return fmt.Errorf("advisorywatch: invalid release entry %q", k)
		}
	}
	for k, v := range s.GoVulnEntries {
		if k == "" || v.Module == "" || v.ID == "" {
			return fmt.Errorf("advisorywatch: invalid Go vuln entry %q", k)
		}
	}
	for k, gr := range s.GoReleases {
		if k == "" || gr.Version == "" || k != gr.Version {
			return fmt.Errorf("advisorywatch: invalid Go release key/version %q/%q", k, gr.Version)
		}
	}
	return nil
}

// LoadState reads and strictly validates a persisted WatchState JSON file.
// Missing, unreadable, malformed, or schema-mismatched state fails closed.
func LoadState(path string) (*WatchState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("advisorywatch: read state file %s: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("advisorywatch: state file %s is empty", path)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var st WatchState
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("advisorywatch: decode state file %s: %w", path, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("advisorywatch: state file %s contains trailing data", path)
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
		return fmt.Errorf("advisorywatch: marshal state: %w", err)
	}
	raw = append(raw, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("advisorywatch: create state directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("advisorywatch: create temp state file: %w", err)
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
		return fmt.Errorf("advisorywatch: write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("advisorywatch: sync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("advisorywatch: close temp state file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return fmt.Errorf("advisorywatch: chmod temp state file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("advisorywatch: rename state file into place: %w", err)
	}
	cleanup = false
	return nil
}
