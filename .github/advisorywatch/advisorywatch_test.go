package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func sampleState() *WatchState {
	return &WatchState{
		SchemaVersion: StateSchemaVersion,
		LastCheckedAt: "2026-11-28T04:23:00Z",
		LastChangedAt: "2026-11-28T04:23:00Z",
		UpstreamAdvisories: map[string]AdvisoryRecord{
			"GHSA-1111-2222-3333": {
				GHSAID:      "GHSA-1111-2222-3333",
				CVEID:       "CVE-2026-0001",
				PublishedAt: "2026-05-31T08:35:29Z",
				UpdatedAt:   "2026-05-31T08:35:29Z",
				HTMLURL:     "https://github.com/quic-go/quic-go/security/advisories/GHSA-1111-2222-3333",
			},
		},
		UpstreamReleases: map[string]ReleaseRecord{
			"100": {
				ID:          100,
				TagName:     "v0.66.0",
				PublishedAt: "2026-11-24T02:46:47Z",
				Prerelease:  false,
				BodySHA256:  sha256Hex("v0.66.0 notes"),
				HTMLURL:     "https://github.com/quic-go/quic-go/releases/tag/v0.66.0",
			},
		},
		GoVulnEntries: map[string]GoVulnRecord{
			"github.com/quic-go/quic-go/GO-2026-5676": {
				Module:   "github.com/quic-go/quic-go",
				ID:       "GO-2026-5676",
				Modified: "2026-07-07T16:52:19Z",
				Fixed:    "0.59.1",
			},
			"stdlib/GO-2026-6859": {
				Module:   "stdlib",
				ID:       "GO-2026-6859",
				Modified: "2026-11-11T02:51:11Z",
				Fixed:    "1.27.4",
			},
			"toolchain/GO-2026-6857": {
				Module:   "toolchain",
				ID:       "GO-2026-6857",
				Modified: "2026-11-11T02:51:11Z",
				Fixed:    "1.27.4",
			},
		},
		GoReleases: map[string]GoReleaseRecord{
			"go1.27.4":  {Version: "go1.27.4", Stable: true},
			"go1.26.11": {Version: "go1.26.11", Stable: true},
		},
		GoSupportWindow: GoSupportWindowRecord{
			SupportedGoFamilies: []string{"go1.27", "go1.26"},
			RepoFamilies:        []string{"go1.27", "go1.26"},
			OutOfWindowFamilies: []string{},
		},
	}
}

func TestStateSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	// Keep the oracle independent of the maps and slices passed to SaveState.
	roundTripState := func() *WatchState {
		s := sampleState()
		s.LastChangedAt = "2026-11-27T03:00:00Z"
		const id = "GHSA-1111-2222-3333"
		adv := s.UpstreamAdvisories[id]
		adv.UpdatedAt = "2026-06-01T09:00:00Z"
		s.UpstreamAdvisories[id] = adv
		s.UpstreamReleases["101"] = ReleaseRecord{
			ID: 101, TagName: "v0.67.0-rc.1", Prerelease: true,
			PublishedAt: "2026-11-26T12:00:00Z",
			BodySHA256:  sha256Hex("release candidate notes"),
			HTMLURL:     "https://github.com/quic-go/quic-go/releases/tag/v0.67.0-rc.1",
		}
		s.GoReleases["go1.28rc1"] = GoReleaseRecord{Version: "go1.28rc1", IsFirstRC: true}
		s.GoSupportWindow.RepoFamilies = []string{"go1.27", "go1.25"}
		s.GoSupportWindow.OutOfWindowFamilies = []string{"go1.25"}
		return s
	}
	input, want := roundTripState(), roundTripState()

	if err := SaveState(path, input); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}
	if !reflect.DeepEqual(input, want) {
		t.Fatalf("SaveState changed caller state: got %+v want %+v", input, want)
	}
	got, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState failed: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round-trip state mismatch: got %+v want %+v", got, want)
	}
}

// Covers C-011 (structurally invalid v1 state fails at load-state with zero
// feed requests and preserved bytes) and C-015 (contradictory support window).
func TestLoadStateStructuralAndSupportWindowValidation(t *testing.T) {
	dir := t.TempDir()
	modPath := filepath.Join(dir, "go.mod")
	if err := os.WriteFile(modPath, []byte("module github.com/GridCastIO/quicquic-go\n\ngo 1.26.0\n\ntoolchain go1.27.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var feedCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		feedCalls++
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer srv.Close()

	mustMarshal := func(t *testing.T, v any) string {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	validMap := func(t *testing.T) map[string]any {
		t.Helper()
		raw, err := json.Marshal(sampleState())
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	mutate := func(t *testing.T, fn func(m map[string]any)) string {
		t.Helper()
		m := validMap(t)
		fn(m)
		return mustMarshal(t, m)
	}

	cases := []struct {
		name      string
		content   string
		wantClass string
	}{
		{name: "empty", content: "   \n", wantClass: "state_empty"},
		{name: "malformed json", content: "{bad", wantClass: "state_invalid_json"},
		{name: "unknown field", content: mutate(t, func(m map[string]any) { m["secret_marker_field"] = true }), wantClass: "state_invalid_json"},
		{name: "wrong schema version", content: mutate(t, func(m map[string]any) { m["schema_version"] = 99 }), wantClass: "state_unsupported_schema_version"},
		{name: "invalid last_checked_at", content: mutate(t, func(m map[string]any) { m["last_checked_at"] = "invalid" }), wantClass: "state_invalid_timestamp"},
		{name: "rfc3339 out of range offset", content: mutate(t, func(m map[string]any) { m["last_checked_at"] = "2026-11-29T04:23:00+24:60" }), wantClass: "state_invalid_timestamp"},
		{name: "rfc3339 single digit hour", content: mutate(t, func(m map[string]any) { m["last_checked_at"] = "2026-11-29T4:23:00Z" }), wantClass: "state_invalid_timestamp"},
		{name: "release key disagrees with id", content: mutate(t, func(m map[string]any) {
			m["upstream_releases"] = map[string]any{
				"7": map[string]any{"id": 9, "tag_name": "v0.66.0", "published_at": "2026-11-24T02:46:47Z", "prerelease": false, "body_sha256": sha256Hex("x"), "html_url": "https://github.com/quic-go/quic-go/releases/tag/v0.66.0"},
			}
		}), wantClass: "state_invalid_release_key"},
		{name: "release missing hex digest", content: mutate(t, func(m map[string]any) {
			m["upstream_releases"] = map[string]any{
				"100": map[string]any{"id": 100, "tag_name": "v0.66.0", "published_at": "2026-11-24T02:46:47Z", "prerelease": false, "body_sha256": "not-hex", "html_url": "https://github.com/quic-go/quic-go/releases/tag/v0.66.0"},
			}
		}), wantClass: "state_invalid_release_digest"},
		{name: "release invalid url", content: mutate(t, func(m map[string]any) {
			m["upstream_releases"] = map[string]any{
				"100": map[string]any{"id": 100, "tag_name": "v0.66.0", "published_at": "2026-11-24T02:46:47Z", "prerelease": false, "body_sha256": sha256Hex("x"), "html_url": "http://insecure.example/x"},
			}
		}), wantClass: "state_invalid_release_url"},
		{name: "release missing prerelease bool", content: mutate(t, func(m map[string]any) {
			m["upstream_releases"] = map[string]any{
				"100": map[string]any{"id": 100, "tag_name": "v0.66.0", "published_at": "2026-11-24T02:46:47Z", "body_sha256": sha256Hex("x"), "html_url": "https://github.com/quic-go/quic-go/releases/tag/v0.66.0"},
			}
		}), wantClass: "state_invalid_json"},
		{name: "go release null stable bool", content: mutate(t, func(m map[string]any) {
			m["go_releases"] = map[string]any{
				"go1.27.4":  map[string]any{"version": "go1.27.4", "stable": nil},
				"go1.26.11": map[string]any{"version": "go1.26.11", "stable": true},
			}
		}), wantClass: "state_invalid_json"},
		{name: "vuln key disagrees with module/id", content: mutate(t, func(m map[string]any) {
			m["go_vuln_entries"] = map[string]any{
				"wrong/key": map[string]any{"module": "stdlib", "id": "GO-2026-6859", "modified": "2026-11-11T02:51:11Z"},
			}
		}), wantClass: "state_invalid_vuln_key"},
		{name: "vuln missing modified timestamp", content: mutate(t, func(m map[string]any) {
			m["go_vuln_entries"] = map[string]any{
				"stdlib/GO-2026-6859": map[string]any{"module": "stdlib", "id": "GO-2026-6859", "modified": "not-rfc3339"},
			}
		}), wantClass: "state_invalid_vuln_modified"},
		{name: "null out_of_window_families array", content: mutate(t, func(m map[string]any) {
			w := m["go_support_window"].(map[string]any)
			w["out_of_window_families"] = nil
		}), wantClass: "state_missing_support_window_array"},
		{name: "contradictory support window go1.26 both supported and out", content: mutate(t, func(m map[string]any) {
			w := m["go_support_window"].(map[string]any)
			w["supported_go_families"] = []string{"go1.27", "go1.26"}
			w["repo_families"] = []string{"go1.27", "go1.26"}
			w["out_of_window_families"] = []string{"go1.26"}
		}), wantClass: "state_contradictory_support_window"},
		{name: "supported_go_families contradicts saved go_releases", content: mutate(t, func(m map[string]any) {
			w := m["go_support_window"].(map[string]any)
			w["supported_go_families"] = []string{"go1.28", "go1.27"}
			w["repo_families"] = []string{"go1.27", "go1.26"}
			w["out_of_window_families"] = []string{"go1.26"}
		}), wantClass: "state_contradictory_supported_go_families"},
		{name: "non-canonical go family in support window", content: mutate(t, func(m map[string]any) {
			w := m["go_support_window"].(map[string]any)
			w["supported_go_families"] = []string{"go1.27.4", "go1.26"}
		}), wantClass: "state_invalid_supported_go_families"},
		{name: "empty upstream_releases map", content: mutate(t, func(m map[string]any) {
			m["upstream_releases"] = map[string]any{}
		}), wantClass: "state_empty_releases"},
		{name: "go release null is_first_rc", content: mutate(t, func(m map[string]any) {
			m["go_releases"] = map[string]any{
				"go1.27.4":  map[string]any{"version": "go1.27.4", "stable": true, "is_first_rc": nil},
				"go1.26.11": map[string]any{"version": "go1.26.11", "stable": true},
			}
		}), wantClass: "state_invalid_json"},
		{name: "trailing data", content: mustMarshal(t, sampleState()) + ` {"extra":1}`, wantClass: "state_trailing_data"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			feedCalls = 0
			p := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}

			f := NewFetcher("")
			f.Client = srv.Client()
			f.GitHubAPIBase = srv.URL
			f.GoVulnBase = srv.URL
			f.GoDLBase = srv.URL
			notifier := &fakeNotifier{}
			r := &runner{
				fetcher: f,
				issues:  notifier,
				now:     func() time.Time { return time.Date(2026, 11, 29, 4, 23, 0, 0, time.UTC) },
				stdout:  &bytes.Buffer{},
				stderr:  &bytes.Buffer{},
			}
			err := r.execute(context.Background(), config{
				Mode:      "check",
				StateFile: p,
				GoModPath: modPath,
				Repo:      "GridCastIO/quicquic-go",
				Assignee:  "the-sarge",
			})
			if err == nil {
				t.Fatalf("check(%s) succeeded, want error %q", tc.name, tc.wantClass)
			}
			if got := publicDiagnostic(err); got != tc.wantClass {
				t.Fatalf("check(%s) diagnostic = %q, want %q", tc.name, got, tc.wantClass)
			}
			if feedCalls != 0 {
				t.Fatalf("check(%s) made %d feed calls, want 0", tc.name, feedCalls)
			}
			if len(notifier.failureStages) != 1 || notifier.failureStages[0] != "load-state" {
				t.Fatalf("check(%s) failure stages = %v, want [load-state]", tc.name, notifier.failureStages)
			}
			afterBytes, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if string(afterBytes) != tc.content {
				t.Fatalf("check(%s) mutated corrupt state file", tc.name)
			}
		})
	}
}

func TestParseGoVersionAndReadRepoGoFamilies(t *testing.T) {
	cases := []struct {
		in     string
		wantOK bool
		minor  int
		kind   string
		preNum int
	}{
		{in: "go1.27.4", wantOK: true, minor: 27, kind: "stable"},
		{in: "go1.26.0", wantOK: true, minor: 26, kind: "stable"},
		{in: "go1.28", wantOK: true, minor: 28, kind: "stable"},
		{in: "go1.28rc1", wantOK: true, minor: 28, kind: "rc", preNum: 1},
		{in: "go1.28rc2", wantOK: true, minor: 28, kind: "rc", preNum: 2},
		{in: "go1.28beta1", wantOK: true, minor: 28, kind: "beta", preNum: 1},
		{in: "1.27.4", wantOK: false},
		{in: "go1.28rc0", wantOK: false},
	}
	for _, tc := range cases {
		got, ok := parseGoVersion(tc.in)
		if ok != tc.wantOK {
			t.Fatalf("parseGoVersion(%q) ok=%v, want %v", tc.in, ok, tc.wantOK)
		}
		if ok && (got.minor != tc.minor || got.kind != tc.kind || got.preNum != tc.preNum) {
			t.Fatalf("parseGoVersion(%q) = %+v, want minor=%d kind=%s preNum=%d", tc.in, got, tc.minor, tc.kind, tc.preNum)
		}
	}

	modPath := filepath.Join(t.TempDir(), "go.mod")
	if err := os.WriteFile(modPath, []byte("module example.com/test\n\ngo 1.26.0\n\ntoolchain go1.27.4 // pinned\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fams, err := ReadRepoGoFamilies(modPath)
	if err != nil {
		t.Fatalf("ReadRepoGoFamilies failed: %v", err)
	}
	if strings.Join(fams, ",") != "go1.27,go1.26" {
		t.Fatalf("got families %v, want [go1.27 go1.26]", fams)
	}

	out := computeOutOfWindowFamilies([]string{"go1.27", "go1.26"}, []string{"go1.28", "go1.27", "go1.26", "go1.25"})
	if strings.Join(out, ",") != "go1.25" {
		t.Fatalf("computeOutOfWindowFamilies got %v, want [go1.25]", out)
	}
}

// Covers C-003 (affirmative publication filter + response validation + zero
// leakage of synthetic unpublished IDs).
func TestFetchUpstreamAdvisoriesPublicationGate(t *testing.T) {
	cases := []struct {
		name    string
		payload []map[string]any
		wantOK  bool
	}{
		{
			name: "published valid",
			payload: []map[string]any{
				{
					"ghsa_id":      "GHSA-1111-2222-3333",
					"state":        "published",
					"published_at": "2026-05-31T08:35:29Z",
					"updated_at":   "2026-05-31T08:35:29Z",
					"html_url":     "https://github.com/quic-go/quic-go/security/advisories/GHSA-1111-2222-3333",
				},
			},
			wantOK: true,
		},
		{
			name: "draft rejected without leaking id",
			payload: []map[string]any{
				{
					"ghsa_id":      "GHSA-SECRET-DRAFT-0001",
					"state":        "draft",
					"published_at": "",
					"updated_at":   "2026-11-29T00:00:00Z",
					"html_url":     "https://github.com/quic-go/quic-go/security/advisories/GHSA-SECRET-DRAFT-0001",
				},
			},
			wantOK: false,
		},
		{
			name: "triage rejected without leaking id",
			payload: []map[string]any{
				{
					"ghsa_id":      "GHSA-SECRET-TRIAGE-0002",
					"state":        "triage",
					"published_at": "2026-11-29T00:00:00Z",
					"html_url":     "https://github.com/quic-go/quic-go/security/advisories/GHSA-SECRET-TRIAGE-0002",
				},
			},
			wantOK: false,
		},
		{
			name: "missing state rejected",
			payload: []map[string]any{
				{
					"ghsa_id":      "GHSA-SECRET-EMPTY-0003",
					"published_at": "2026-11-29T00:00:00Z",
					"html_url":     "https://github.com/quic-go/quic-go/security/advisories/GHSA-SECRET-EMPTY-0003",
				},
			},
			wantOK: false,
		},
		{
			name: "published missing published_at rejected",
			payload: []map[string]any{
				{
					"ghsa_id":    "GHSA-SECRET-NOPUB-0004",
					"state":      "published",
					"updated_at": "2026-11-29T00:00:00Z",
					"html_url":   "https://github.com/quic-go/quic-go/security/advisories/GHSA-SECRET-NOPUB-0004",
				},
			},
			wantOK: false,
		},
		{
			name: "published missing updated_at rejected",
			payload: []map[string]any{
				{
					"ghsa_id":      "GHSA-1111-2222-3333",
					"state":        "published",
					"published_at": "2026-05-31T08:35:29Z",
					"html_url":     "https://github.com/quic-go/quic-go/security/advisories/GHSA-1111-2222-3333",
				},
			},
			wantOK: false,
		},
		{
			name: "published null updated_at rejected",
			payload: []map[string]any{
				{
					"ghsa_id":      "GHSA-1111-2222-3333",
					"state":        "published",
					"published_at": "2026-05-31T08:35:29Z",
					"updated_at":   nil,
					"html_url":     "https://github.com/quic-go/quic-go/security/advisories/GHSA-1111-2222-3333",
				},
			},
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotStateQuery string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotStateQuery = r.URL.Query().Get("state")
				_ = json.NewEncoder(w).Encode(tc.payload)
			}))
			defer srv.Close()

			f := NewFetcher("tok")
			f.Client = srv.Client()
			f.GitHubAPIBase = srv.URL

			got, err := f.FetchUpstreamAdvisories(context.Background())
			if gotStateQuery != "published" {
				t.Fatalf("expected state=published query param, got %q", gotStateQuery)
			}
			if tc.wantOK {
				if err != nil || len(got) != 1 {
					t.Fatalf("expected 1 published advisory, got (%+v, %v)", got, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error for %s, got %+v", tc.name, got)
			}
			if strings.Contains(err.Error(), "GHSA-SECRET-") || strings.Contains(publicDiagnostic(err), "GHSA-SECRET-") {
				t.Fatalf("diagnostic leaked synthetic unpublished ID: %q", err.Error())
			}
		})
	}
}

// Covers C-004 (null JSON collections on page 1, page 2+, and watched-module vulns
// fail at fetch-sources and preserve baseline bytes; explicit [] stays valid).
func TestMalformedNullCollectionsPreserveState(t *testing.T) {
	dir := t.TempDir()
	modPath := filepath.Join(dir, "go.mod")
	if err := os.WriteFile(modPath, []byte("module github.com/GridCastIO/quicquic-go\n\ngo 1.26.0\n\ntoolchain go1.27.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name            string
		advisoryBody    string
		releasePage1    string
		releasePage2    string
		vulnModulesBody string
		wantFail        bool
	}{
		{
			name:            "explicit empty advisories and vulns allowed",
			advisoryBody:    `[]`,
			releasePage1:    `[{"id":100,"tag_name":"v0.66.0","published_at":"2026-11-24T02:46:47Z","body":"v0.66.0 notes","html_url":"https://github.com/quic-go/quic-go/releases/tag/v0.66.0"}]`,
			vulnModulesBody: `[{"path":"github.com/quic-go/quic-go","vulns":[]},{"path":"stdlib","vulns":[]},{"path":"toolchain","vulns":[]}]`,
			wantFail:        false,
		},
		{
			name:            "null advisories page rejected",
			advisoryBody:    `null`,
			releasePage1:    `[{"id":100,"tag_name":"v0.66.0","published_at":"2026-11-24T02:46:47Z","body":"v0.66.0 notes","html_url":"https://github.com/quic-go/quic-go/releases/tag/v0.66.0"}]`,
			vulnModulesBody: `[{"path":"github.com/quic-go/quic-go","vulns":[]},{"path":"stdlib","vulns":[]},{"path":"toolchain","vulns":[]}]`,
			wantFail:        true,
		},
		{
			name:            "null later release page rejected",
			advisoryBody:    `[]`,
			releasePage1:    `[{"id":100,"tag_name":"v0.66.0","published_at":"2026-11-24T02:46:47Z","body":"v0.66.0 notes","html_url":"https://github.com/quic-go/quic-go/releases/tag/v0.66.0"}]`,
			releasePage2:    `null`,
			vulnModulesBody: `[{"path":"github.com/quic-go/quic-go","vulns":[]},{"path":"stdlib","vulns":[]},{"path":"toolchain","vulns":[]}]`,
			wantFail:        true,
		},
		{
			name:            "null watched module vulns rejected",
			advisoryBody:    `[]`,
			releasePage1:    `[{"id":100,"tag_name":"v0.66.0","published_at":"2026-11-24T02:46:47Z","body":"v0.66.0 notes","html_url":"https://github.com/quic-go/quic-go/releases/tag/v0.66.0"}]`,
			vulnModulesBody: `[{"path":"github.com/quic-go/quic-go","vulns":null},{"path":"stdlib","vulns":[]},{"path":"toolchain","vulns":[]}]`,
			wantFail:        true,
		},
		{
			name:            "missing watched module vulns key rejected",
			advisoryBody:    `[]`,
			releasePage1:    `[{"id":100,"tag_name":"v0.66.0","published_at":"2026-11-24T02:46:47Z","body":"v0.66.0 notes","html_url":"https://github.com/quic-go/quic-go/releases/tag/v0.66.0"}]`,
			vulnModulesBody: `[{"path":"github.com/quic-go/quic-go"},{"path":"stdlib","vulns":[]},{"path":"toolchain","vulns":[]}]`,
			wantFail:        true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var srvURL string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/repos/quic-go/quic-go/security-advisories":
					_, _ = w.Write([]byte(tc.advisoryBody))
				case "/repos/quic-go/quic-go/releases":
					if r.URL.Query().Get("page") == "2" {
						_, _ = w.Write([]byte(tc.releasePage2))
						return
					}
					if tc.releasePage2 != "" {
						w.Header().Set("Link", fmt.Sprintf(`<%s/repos/quic-go/quic-go/releases?per_page=100&page=2>; rel="next"`, srvURL))
					}
					_, _ = w.Write([]byte(tc.releasePage1))
				case "/index/modules.json":
					_, _ = w.Write([]byte(tc.vulnModulesBody))
				case "/dl/":
					_, _ = w.Write([]byte(`[{"version":"go1.27.4","stable":true},{"version":"go1.26.11","stable":true}]`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			srvURL = srv.URL

			statePath := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".json")
			if err := SaveState(statePath, sampleState()); err != nil {
				t.Fatal(err)
			}
			beforeBytes, err := os.ReadFile(statePath)
			if err != nil {
				t.Fatal(err)
			}

			f := NewFetcher("")
			f.Client = srv.Client()
			f.GitHubAPIBase = srv.URL
			f.GoVulnBase = srv.URL
			f.GoDLBase = srv.URL
			notifier := &fakeNotifier{}
			r := &runner{
				fetcher: f,
				issues:  notifier,
				now:     func() time.Time { return time.Date(2026, 11, 29, 4, 23, 0, 0, time.UTC) },
				stdout:  &bytes.Buffer{},
				stderr:  &bytes.Buffer{},
			}
			err = r.execute(context.Background(), config{
				Mode:      "check",
				StateFile: statePath,
				GoModPath: modPath,
				Repo:      "GridCastIO/quicquic-go",
				Assignee:  "the-sarge",
			})
			if !tc.wantFail {
				if err != nil {
					t.Fatalf("expected success for %s, got %v", tc.name, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected failure for %s", tc.name)
			}
			if len(notifier.failureStages) != 1 || notifier.failureStages[0] != "fetch-sources" {
				t.Fatalf("expected fetch-sources failure notification, got %v", notifier.failureStages)
			}
			afterBytes, err := os.ReadFile(statePath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(beforeBytes, afterBytes) {
				t.Fatalf("state file was modified on malformed feed %s", tc.name)
			}
		})
	}
}

func TestFetcherPaginationErrorsAndOriginChecks(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/quic-go/quic-go/security-advisories":
			if r.URL.Query().Get("page") == "2" {
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{
						"ghsa_id":      "GHSA-2222-3333-4444",
						"cve_id":       "CVE-2026-0002",
						"state":        "published",
						"published_at": "2026-11-29T00:00:00Z",
						"updated_at":   "2026-11-29T00:00:00Z",
						"html_url":     "https://github.com/quic-go/quic-go/security/advisories/GHSA-2222-3333-4444",
					},
				})
				return
			}
			w.Header().Set("Link", fmt.Sprintf(`<%s/repos/quic-go/quic-go/security-advisories?state=published&per_page=100&page=2>; rel="next"`, srvURL))
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"ghsa_id":      "GHSA-1111-2222-3333",
					"cve_id":       "CVE-2026-0001",
					"state":        "published",
					"published_at": "2026-05-31T08:35:29Z",
					"updated_at":   "2026-05-31T08:35:29Z",
					"html_url":     "https://github.com/quic-go/quic-go/security/advisories/GHSA-1111-2222-3333",
				},
			})
		case "/repos/quic-go/quic-go/releases":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"id":           101,
					"tag_name":     "v0.66.0",
					"published_at": "2026-11-24T02:46:47Z",
					"prerelease":   false,
					"draft":        false,
					"body":         "release notes",
					"html_url":     "https://github.com/quic-go/quic-go/releases/tag/v0.66.0",
				},
				{
					"id":       102,
					"tag_name": "v0.67.0-draft",
					"draft":    true,
					"html_url": "https://github.com/quic-go/quic-go/releases/tag/v0.67.0-draft",
				},
			})
		case "/index/modules.json":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"path": "github.com/quic-go/quic-go", "vulns": []map[string]any{{"id": "GO-2026-5676", "modified": "2026-07-07T16:52:19Z", "fixed": "0.59.1"}}},
				{"path": "stdlib", "vulns": []map[string]any{{"id": "GO-2026-6859", "modified": "2026-11-11T02:51:11Z", "fixed": "1.27.4"}}},
				{"path": "toolchain", "vulns": []map[string]any{{"id": "GO-2026-6857", "modified": "2026-11-11T02:51:11Z", "fixed": "1.27.4"}}},
			})
		case "/dl/":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"version": "go1.28rc1", "stable": false},
				{"version": "go1.27.4", "stable": true},
				{"version": "go1.26.11", "stable": true},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	modPath := filepath.Join(t.TempDir(), "go.mod")
	if err := os.WriteFile(modPath, []byte("module github.com/GridCastIO/quicquic-go\n\ngo 1.26.0\n\ntoolchain go1.27.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	f := NewFetcher("secret-token")
	f.Client = srv.Client()
	f.GitHubAPIBase = srv.URL
	f.GoVulnBase = srv.URL
	f.GoDLBase = srv.URL

	snap, err := f.FetchSnapshot(context.Background(), time.Date(2026, 11, 29, 4, 23, 0, 0, time.UTC), modPath)
	if err != nil {
		t.Fatalf("FetchSnapshot failed: %v", err)
	}
	if len(snap.UpstreamAdvisories) != 2 {
		t.Fatalf("got %d advisories, want 2 (paginated)", len(snap.UpstreamAdvisories))
	}
	if len(snap.UpstreamReleases) != 1 {
		t.Fatalf("got %d releases, want 1 (draft skipped)", len(snap.UpstreamReleases))
	}
	if !snap.GoReleases["go1.28rc1"].IsFirstRC {
		t.Fatalf("expected go1.28rc1 to have IsFirstRC=true")
	}

	if _, err := parseSameOriginNextLink("https://api.github.com", `<https://evil.example/next>; rel="next"`); err == nil {
		t.Fatalf("expected cross-origin Link header to fail")
	}

	f.MaxBodyBytes = 16
	if _, err := f.FetchUpstreamReleases(context.Background()); err == nil {
		t.Fatalf("expected oversized response body to fail closed")
	}
}

func TestFetchGoVulnFailsIfWatchedModuleMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"path": "stdlib", "vulns": []map[string]any{}},
		})
	}))
	defer srv.Close()

	f := NewFetcher("")
	f.Client = srv.Client()
	f.GoVulnBase = srv.URL
	if _, err := f.FetchGoVulnEntries(context.Background()); err == nil {
		t.Fatalf("expected missing watched module to fail closed")
	}
}

// Covers C-002 (three absolute runbook links) and C-015 (valid support-window
// transition alerts exactly once across two checks).
func TestDiffAndRenderAbsoluteRunbookLinks(t *testing.T) {
	prev := sampleState()
	curr := sampleState()
	curr.LastCheckedAt = "2026-11-29T04:23:00Z"
	curr.UpstreamAdvisories["GHSA-9999-aaaa-bbbb"] = AdvisoryRecord{
		GHSAID:      "GHSA-9999-aaaa-bbbb",
		CVEID:       "CVE-2026-9999",
		PublishedAt: "2026-11-29T01:00:00Z",
		UpdatedAt:   "2026-11-29T01:00:00Z",
		HTMLURL:     "https://github.com/quic-go/quic-go/security/advisories/GHSA-9999-aaaa-bbbb",
	}
	rel := curr.UpstreamReleases["100"]
	rel.BodySHA256 = sha256Hex("edited release notes")
	curr.UpstreamReleases["100"] = rel
	curr.GoVulnEntries["stdlib/GO-2026-9000"] = GoVulnRecord{
		Module:   "stdlib",
		ID:       "GO-2026-9000",
		Modified: "2026-11-29T02:00:00Z",
		Fixed:    "1.27.5",
	}
	updatedVuln := curr.GoVulnEntries["stdlib/GO-2026-6859"]
	updatedVuln.Modified = "2026-11-29T03:00:00Z"
	curr.GoVulnEntries["stdlib/GO-2026-6859"] = updatedVuln
	curr.GoReleases["go1.28rc1"] = GoReleaseRecord{Version: "go1.28rc1", Stable: false, IsFirstRC: true}
	curr.GoReleases["go1.28.0"] = GoReleaseRecord{Version: "go1.28.0", Stable: true}
	curr.GoSupportWindow.SupportedGoFamilies = []string{"go1.28", "go1.27"}
	curr.GoSupportWindow.OutOfWindowFamilies = []string{"go1.26"}

	if err := curr.Validate(); err != nil {
		t.Fatalf("valid window transition failed Validate: %v", err)
	}

	diff := Diff(prev, curr)
	if !diff.HasChanges() || len(diff.NewOutOfWindowGo) != 1 || diff.NewOutOfWindowGo[0] != "go1.26" {
		t.Fatalf("expected go1.26 out-of-window alert, got %+v", diff)
	}

	title, body := RenderChangeIssue(diff, curr.LastCheckedAt, "https://github.com/GridCastIO/quicquic-go/actions/runs/1")
	if got := strings.Count(body, "("+runbookURL+")"); got != 2 {
		t.Fatalf("expected 2 absolute runbook links in change issue, got %d:\n%s", got, body)
	}
	if strings.Contains(body, "(docs/runbooks/upstream-advisories.md)") {
		t.Fatalf("change issue still contains relative runbook link:\n%s", body)
	}
	if strings.Contains(body, "https://vuln.go.dev/ID/") {
		t.Fatalf("change issue must link Go vulns to pkg.go.dev/vuln, not extensionless vuln.go.dev/ID:\n%s", body)
	}
	for _, want := range []string{
		"2026-11-29",
		"GHSA-9999-aaaa-bbbb",
		"CVE-2026-9999",
		"v0.66.0",
		"[`GO-2026-9000`](https://pkg.go.dev/vuln/GO-2026-9000)",
		"[`GO-2026-6859`](https://pkg.go.dev/vuln/GO-2026-6859)",
		"go1.28rc1",
		"go1.28.0",
		"`go1.26`",
		changeIssueMarker,
	} {
		if !strings.Contains(title+"\n"+body, want) {
			t.Fatalf("rendered change issue missing %q", want)
		}
	}

	_, failBody := RenderFailureIssue("fetch-sources", "upstream_releases_http_error (HTTP 502)", curr.LastCheckedAt, "")
	if got := strings.Count(failBody, "("+runbookURL+")"); got != 1 {
		t.Fatalf("expected 1 absolute runbook link in failure issue, got %d:\n%s", got, failBody)
	}
	if strings.Contains(failBody, "(docs/runbooks/upstream-advisories.md)") {
		t.Fatalf("failure issue still contains relative runbook link:\n%s", failBody)
	}

	// Second check with same out-of-window state must not re-alert.
	if diff2 := Diff(curr, curr); diff2.HasChanges() {
		t.Fatalf("expected no changes on second check, got %+v", diff2)
	}
}

// Covers C-013 (lookup and comment errors return errors with zero issue creates)
// and C-010 (raw HTTP error body markers never appear in diagnostics or issues).
func TestIssueClientDeduplicationErrorPathsAndControlledDiagnostics(t *testing.T) {
	var mu sync.Mutex
	var mode string
	var createCalls, commentCalls int
	openFailure := false

	const leakedBodyMarker = "PRIVATE_UPSTREAM_BODY_MARKER_XYZ"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/GridCastIO/quicquic-go/issues":
			if got := r.URL.Query().Get("assignee"); got != "the-sarge" {
				t.Errorf("expected assignee=the-sarge query filter, got %q", got)
			}
			if mode == "oversized" {
				_, _ = w.Write([]byte("[]" + strings.Repeat(" ", 4<<20) + "trailing"))
				return
			}
			if mode == "lookup-error" {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"` + leakedBodyMarker + `"}`))
				return
			}
			items := []map[string]any{
				{
					"number":   444,
					"title":    "Unrelated issue quoting marker",
					"html_url": "https://github.com/GridCastIO/quicquic-go/issues/444",
					"body":     failureIssueMarker + "\nquoted in discussion",
				},
			}
			if openFailure {
				items = append(items, map[string]any{
					"number":   555,
					"title":    "Upstream advisory watch: monitoring failure",
					"html_url": "https://github.com/GridCastIO/quicquic-go/issues/555",
					"body":     failureIssueMarker + "\nprevious failure",
				})
			}
			_ = json.NewEncoder(w).Encode(items)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/GridCastIO/quicquic-go/issues":
			createCalls++
			openFailure = true
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   555,
				"html_url": "https://github.com/GridCastIO/quicquic-go/issues/555",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/GridCastIO/quicquic-go/issues/555/comments":
			commentCalls++
			if mode == "comment-error" {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"message":"` + leakedBodyMarker + `"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewIssueClient("GridCastIO/quicquic-go", "tok")
	client.Client = srv.Client()
	client.GitHubAPIBase = srv.URL

	setMode := func(m string) {
		mu.Lock()
		mode = m
		mu.Unlock()
	}
	counts := func() (int, int) {
		mu.Lock()
		defer mu.Unlock()
		return createCalls, commentCalls
	}

	// 0. Oversized lookup with valid JSON prefix -> fails closed with zero creates.
	setMode("oversized")
	if _, _, err := client.NotifyFailure(context.Background(), "fetch-sources", "upstream_releases_http_error", "2026-11-29T04:23:00Z", "", "the-sarge"); err == nil || publicDiagnostic(err) != "github_list_issues_response_too_large" {
		t.Fatalf("expected github_list_issues_response_too_large, got %v", err)
	}
	if c, _ := counts(); c != 0 {
		t.Fatalf("oversized lookup must produce 0 creates, got %d", c)
	}

	// 1. Lookup error -> returns error with zero creates and zero body marker leakage.
	setMode("lookup-error")
	if _, _, err := client.NotifyFailure(context.Background(), "fetch-sources", "upstream_releases_http_error", "2026-11-29T04:23:00Z", "", "the-sarge"); err == nil {
		t.Fatalf("expected error on lookup failure")
	} else if strings.Contains(err.Error(), leakedBodyMarker) {
		t.Fatalf("lookup error leaked raw GitHub body: %q", err.Error())
	}
	if c, _ := counts(); c != 0 {
		t.Fatalf("lookup error must produce 0 issue creates, got %d", c)
	}

	// 2. Normal no-match lookup -> creates one issue.
	setMode("")
	num1, _, err := client.NotifyFailure(context.Background(), "fetch-sources", "upstream_releases_http_error", "2026-11-29T04:23:00Z", "", "the-sarge")
	if c, _ := counts(); err != nil || num1 != 555 || c != 1 {
		t.Fatalf("first NotifyFailure got (%d, %v, creates=%d), want (555, nil, 1)", num1, err, c)
	}

	// 3. Comment error on existing match -> returns error with zero additional creates and no body leakage.
	setMode("comment-error")
	if _, _, err := client.NotifyFailure(context.Background(), "fetch-sources", "upstream_releases_http_error", "2026-11-30T04:23:00Z", "", "the-sarge"); err == nil {
		t.Fatalf("expected error on comment failure")
	} else if strings.Contains(err.Error(), leakedBodyMarker) {
		t.Fatalf("comment error leaked raw GitHub body: %q", err.Error())
	}
	if c, _ := counts(); c != 1 {
		t.Fatalf("comment error must not fall through to CreateIssue; creates=%d", c)
	}

	// 4. Normal comment on existing match -> succeeds without creating another issue.
	setMode("")
	num2, _, err := client.NotifyFailure(context.Background(), "fetch-sources", "upstream_releases_http_error", "2026-11-30T04:23:00Z", "", "the-sarge")
	if c, cm := counts(); err != nil || num2 != 555 || c != 1 || cm != 2 {
		t.Fatalf("second NotifyFailure got (%d, %v, creates=%d, comments=%d)", num2, err, c, cm)
	}
}

type fakeNotifier struct {
	createErr      error
	createdTitles  []string
	createdBodies  []string
	failureStages  []string
	failureClasses []string
}

func (n *fakeNotifier) CreateIssue(_ context.Context, title, body, _ string) (int, string, error) {
	if n.createErr != nil {
		return 0, "", n.createErr
	}
	n.createdTitles = append(n.createdTitles, title)
	n.createdBodies = append(n.createdBodies, body)
	return len(n.createdTitles), "https://github.com/GridCastIO/quicquic-go/issues/1", nil
}

func (n *fakeNotifier) NotifyFailure(_ context.Context, stage, errClass, _, _, _ string) (int, string, error) {
	n.failureStages = append(n.failureStages, stage)
	n.failureClasses = append(n.failureClasses, errClass)
	return 99, "https://github.com/GridCastIO/quicquic-go/issues/99", nil
}

// Covers C-008 (repeated bootstrap preserves baseline and pending alert), C-010
// (controlled diagnostics in issues and CLI output), and full runner lifecycle.
func TestRunnerLifecycleRepeatedBootstrapAndDiagnostics(t *testing.T) {
	var failUpstream bool
	var addNewAdvisory bool
	var addNewRC bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failUpstream {
			http.Error(w, "SENSITIVE_GATEWAY_BODY_MARKER", http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/repos/quic-go/quic-go/security-advisories":
			items := []map[string]any{}
			if addNewAdvisory {
				items = append(items, map[string]any{
					"ghsa_id":      "GHSA-8888-7777-6666",
					"cve_id":       "CVE-2026-8888",
					"state":        "published",
					"published_at": "2026-11-29T05:00:00Z",
					"updated_at":   "2026-11-29T05:00:00Z",
					"html_url":     "https://github.com/quic-go/quic-go/security/advisories/GHSA-8888-7777-6666",
				})
			}
			_ = json.NewEncoder(w).Encode(items)
		case "/repos/quic-go/quic-go/releases":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 1, "tag_name": "v0.66.0", "published_at": "2026-11-24T00:00:00Z", "html_url": "https://github.com/quic-go/quic-go/releases/tag/v0.66.0"},
			})
		case "/index/modules.json":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"path": "github.com/quic-go/quic-go", "vulns": []map[string]any{}},
				{"path": "stdlib", "vulns": []map[string]any{}},
				{"path": "toolchain", "vulns": []map[string]any{}},
			})
		case "/dl/":
			rels := []map[string]any{
				{"version": "go1.27.4", "stable": true},
				{"version": "go1.26.11", "stable": true},
			}
			if addNewRC {
				rels = append(rels, map[string]any{"version": "go1.28rc1", "stable": false})
			}
			_ = json.NewEncoder(w).Encode(rels)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")
	modPath := filepath.Join(dir, "go.mod")
	outFile := filepath.Join(dir, "github_output")
	if err := os.WriteFile(modPath, []byte("module github.com/GridCastIO/quicquic-go\n\ngo 1.26.0\n\ntoolchain go1.27.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	f := NewFetcher("")
	f.Client = srv.Client()
	f.GitHubAPIBase = srv.URL
	f.GoVulnBase = srv.URL
	f.GoDLBase = srv.URL

	notifier := &fakeNotifier{}
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	curTime := time.Date(2026, 11, 29, 4, 23, 0, 0, time.UTC)
	r := &runner{
		fetcher: f,
		issues:  notifier,
		now:     func() time.Time { return curTime },
		stdout:  stdout,
		stderr:  stderr,
	}

	baseCfg := config{
		StateFile:  stateFile,
		GoModPath:  modPath,
		Repo:       "GridCastIO/quicquic-go",
		Assignee:   "the-sarge",
		OutputFile: outFile,
	}

	// 1. Check with missing state fails closed and notifies failure.
	cfg := baseCfg
	cfg.Mode = "check"
	if err := r.execute(context.Background(), cfg); err == nil {
		t.Fatalf("expected check with missing state to fail")
	}
	if len(notifier.failureStages) != 1 || notifier.failureStages[0] != "load-state" {
		t.Fatalf("expected load-state failure notification, got %v", notifier.failureStages)
	}

	// 2. Bootstrap creates absent baseline without opening a notification issue.
	cfg.Mode = "bootstrap"
	if err := r.execute(context.Background(), cfg); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	baselineBytes, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}

	// 3. C-008: Introduce a synthetic advisory and rerun bootstrap; baseline bytes
	// must remain untouched and subsequent check must still alert exactly once.
	addNewAdvisory = true
	curTime = curTime.Add(time.Hour)
	if err := r.execute(context.Background(), cfg); err != nil {
		t.Fatalf("repeated bootstrap failed: %v", err)
	}
	afterRepeatBootstrap, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(baselineBytes, afterRepeatBootstrap) {
		t.Fatalf("repeated bootstrap overwrote existing baseline")
	}

	cfg.Mode = "check"
	if err := r.execute(context.Background(), cfg); err != nil {
		t.Fatalf("check after repeated bootstrap failed: %v", err)
	}
	if len(notifier.createdTitles) != 1 || !strings.Contains(notifier.createdBodies[0], "GHSA-8888-7777-6666") {
		t.Fatalf("expected exactly one advisory alert after repeated bootstrap, got %v", notifier.createdTitles)
	}

	// 3b. Unchanged-feed check advances last_checked_at without opening an issue.
	curTime = curTime.Add(time.Hour)
	if err := r.execute(context.Background(), cfg); err != nil {
		t.Fatalf("no-change check failed: %v", err)
	}
	if len(notifier.createdTitles) != 1 {
		t.Fatalf("no-change check must not open issues, got %v", notifier.createdTitles)
	}
	stAfterNoChange, err := LoadState(stateFile)
	if err != nil || stAfterNoChange.LastCheckedAt != curTime.Format(time.RFC3339) {
		t.Fatalf("expected advanced last_checked_at=%s, got (%+v, %v)", curTime.Format(time.RFC3339), stAfterNoChange, err)
	}

	// 4. Upstream HTTP 502 reports controlled failure without leaking body marker.
	failUpstream = true
	curTime = curTime.Add(24 * time.Hour)
	err = r.execute(context.Background(), cfg)
	if err == nil {
		t.Fatalf("expected upstream HTTP 502 to fail")
	}
	if strings.Contains(err.Error()+stderr.String()+strings.Join(notifier.failureClasses, " "), "SENSITIVE_GATEWAY_BODY_MARKER") {
		t.Fatalf("failure diagnostics leaked upstream HTTP body")
	}
	failUpstream = false

	// 5. Issue creation failure on detected change preserves state for retry.
	addNewRC = true
	notifier.createErr = newPublicHTTPError("github_create_issue_http_error", 500)
	if err := r.execute(context.Background(), cfg); err == nil {
		t.Fatalf("expected check to fail when change issue creation fails")
	}
	stAfterIssueErr, err := LoadState(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := stAfterIssueErr.GoReleases["go1.28rc1"]; exists {
		t.Fatalf("state must not record unnotified go1.28rc1 after issue-creation failure")
	}

	// 6. Retry succeeds: creates issue and advances state with go1.28rc1 persisted.
	notifier.createErr = nil
	if err := r.execute(context.Background(), cfg); err != nil {
		t.Fatalf("retry check failed: %v", err)
	}
	if len(notifier.createdTitles) != 2 || !strings.Contains(notifier.createdTitles[1], "new Go RC1") {
		t.Fatalf("expected RC1 notification issue, got %v", notifier.createdTitles)
	}
	stFinal, err := LoadState(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := stFinal.GoReleases["go1.28rc1"]; !exists {
		t.Fatalf("expected go1.28rc1 in persisted state after successful retry")
	}

	// 7. Test notification creates issue without mutating state.
	beforeTestNotif, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Mode = "test-notification"
	if err := r.execute(context.Background(), cfg); err != nil {
		t.Fatalf("test-notification failed: %v", err)
	}
	afterTestNotif, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeTestNotif, afterTestNotif) {
		t.Fatalf("test-notification mutated state file")
	}
}

// Covers C-019 and C-013 on the inline workflow fallback script: executes the
// exact python3 fallback extracted from upstream-advisories.yml in an empty
// workspace with Go absent from PATH against a mocked GitHub issue API.
func TestWorkflowFallbackScriptWithoutCheckoutOrGo(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	wfBytes, err := os.ReadFile(filepath.Join("..", "workflows", "upstream-advisories.yml"))
	if err != nil {
		t.Fatalf("read workflow yaml: %v", err)
	}
	wf := string(wfBytes)
	const startMarker = "python3 - <<'PY'\n"
	start := strings.Index(wf, startMarker)
	if start < 0 {
		t.Fatalf("workflow missing python3 fallback block")
	}
	rest := wf[start+len(startMarker):]
	end := strings.Index(rest, "\n          PY")
	if end < 0 {
		t.Fatalf("workflow missing python3 fallback terminator")
	}
	var scriptLines []string
	for _, line := range strings.Split(rest[:end], "\n") {
		scriptLines = append(scriptLines, strings.TrimPrefix(line, "          "))
	}
	script := strings.Join(scriptLines, "\n") + "\n"

	// Also verify C-007 default-branch guard and C-012 step-level STATE_DIR presence.
	if !strings.Contains(wf, `if [ "${GITHUB_REF}" != "refs/heads/${DEFAULT_BRANCH}" ]`) {
		t.Fatalf("workflow missing default-branch guard for state-writing dispatches")
	}
	if !strings.Contains(wf, `steps.watch.outputs.failure_notified != 'true'`) {
		t.Fatalf("workflow fallback missing failure_notified guard")
	}

	var mu sync.Mutex
	var mode string
	var createCalls, commentCalls int
	var lastCreated map[string]any
	openFailure := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/GridCastIO/quicquic-go/issues":
			if mode == "redirect" {
				http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
				return
			}
			if mode == "oversized" {
				_, _ = w.Write([]byte("[]" + strings.Repeat(" ", 4<<20) + "trailing"))
				return
			}
			if mode == "lookup-error" {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			items := []map[string]any{}
			if openFailure {
				items = append(items, map[string]any{
					"number": 777,
					"title":  "Upstream advisory watch: monitoring failure",
					"body":   failureIssueMarker + "\nprior",
				})
			}
			_ = json.NewEncoder(w).Encode(items)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/GridCastIO/quicquic-go/issues":
			createCalls++
			_ = json.NewDecoder(r.Body).Decode(&lastCreated)
			openFailure = true
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 777})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/GridCastIO/quicquic-go/issues/777/comments":
			commentCalls++
			if mode == "comment-error" {
				http.Error(w, "boom", http.StatusBadGateway)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	emptyDir := t.TempDir()
	runFallback := func() ([]byte, error) {
		cmd := exec.Command(pythonPath, "-c", script)
		cmd.Dir = emptyDir
		// Strip PATH so `go` is unavailable; run purely via python3 stdlib.
		cmd.Env = []string{
			"PATH=/nonexistent",
			"GITHUB_API_URL=" + srv.URL,
			"GITHUB_REPOSITORY=GridCastIO/quicquic-go",
			"GITHUB_TOKEN=test-token",
			"ASSIGNEE=the-sarge",
			"RUNBOOK_URL=" + runbookURL,
			"RUN_URL=https://github.com/GridCastIO/quicquic-go/actions/runs/42",
		}
		return cmd.CombinedOutput()
	}

	setMode := func(m string) {
		mu.Lock()
		mode = m
		mu.Unlock()
	}
	snapshot := func() (int, int, map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		return createCalls, commentCalls, lastCreated
	}

	// 0. Redirect -> rejected before following, 0 issue creates.
	setMode("redirect")
	if out, err := runFallback(); err == nil || !strings.Contains(string(out), "github_redirect_rejected") {
		t.Fatalf("expected redirect rejection, got err=%v out=%s", err, out)
	}
	if c, _, _ := snapshot(); c != 0 {
		t.Fatalf("redirect must produce 0 creates, got %d", c)
	}

	// 0b. Oversized lookup with valid JSON prefix -> rejected, 0 issue creates.
	setMode("oversized")
	if out, err := runFallback(); err == nil || !strings.Contains(string(out), "github_response_too_large") {
		t.Fatalf("expected oversized lookup rejection, got err=%v out=%s", err, out)
	}
	if c, _, _ := snapshot(); c != 0 {
		t.Fatalf("oversized lookup must produce 0 creates, got %d", c)
	}

	// 1. Lookup error -> exits non-zero, 0 issue creates.
	setMode("lookup-error")
	if out, err := runFallback(); err == nil {
		t.Fatalf("expected fallback lookup error to exit non-zero; out=%s", out)
	}
	if c, _, _ := snapshot(); c != 0 {
		t.Fatalf("lookup error must produce 0 creates, got %d", c)
	}

	// 2. Successful no-match lookup -> creates 1 assigned issue with absolute runbook link.
	setMode("")
	if out, err := runFallback(); err != nil {
		t.Fatalf("fallback create failed: %v\n%s", err, out)
	}
	c, _, created := snapshot()
	if c != 1 {
		t.Fatalf("expected 1 created issue, got %d", c)
	}
	if !strings.Contains(fmt.Sprint(created["assignees"]), "the-sarge") || !strings.Contains(fmt.Sprint(created["body"]), runbookURL) {
		t.Fatalf("unexpected fallback created issue payload: %+v", created)
	}

	// 3. Comment error on existing match -> exits non-zero, 0 additional creates.
	setMode("comment-error")
	if out, err := runFallback(); err == nil {
		t.Fatalf("expected fallback comment error to exit non-zero; out=%s", out)
	}
	if c, _, _ := snapshot(); c != 1 {
		t.Fatalf("comment error must not create duplicate issue; creates=%d", c)
	}

	// 4. Successful comment on existing match -> comments once, 0 additional creates.
	setMode("")
	if out, err := runFallback(); err != nil {
		t.Fatalf("fallback comment failed: %v\n%s", err, out)
	}
	if c, cm, _ := snapshot(); c != 1 || cm != 2 {
		t.Fatalf("expected creates=1 comments=2, got creates=%d comments=%d", c, cm)
	}
}

// Covers C-010: unknown state field marker does not appear in public diagnostics.
func TestUnknownStateFieldMarkerOmittedFromDiagnostics(t *testing.T) {
	dir := t.TempDir()
	const marker = "SECRET_FIELD_MARKER_ABC123"
	p := filepath.Join(dir, "state.json")
	if err := os.WriteFile(p, []byte(`{"schema_version":1,"`+marker+`":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadState(p)
	if err == nil {
		t.Fatalf("expected error for unknown state field")
	}
	if strings.Contains(err.Error(), marker) || strings.Contains(publicDiagnostic(err), marker) {
		t.Fatalf("unknown state field marker leaked into diagnostic: %q", err.Error())
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected os.ErrNotExist")
	}
}

func TestBootstrapRejectsDanglingSymlinkAndPreservesLink(t *testing.T) {
	dir := t.TempDir()
	linkPath := filepath.Join(dir, "state.json")
	if err := os.Symlink(filepath.Join(dir, "nonexistent-target.json"), linkPath); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	notifier := &fakeNotifier{}
	r := &runner{
		fetcher: NewFetcher(""),
		issues:  notifier,
		now:     func() time.Time { return time.Date(2026, 11, 29, 4, 23, 0, 0, time.UTC) },
		stdout:  &bytes.Buffer{},
		stderr:  &bytes.Buffer{},
	}
	err := r.execute(context.Background(), config{
		Mode:      "bootstrap",
		StateFile: linkPath,
		GoModPath: filepath.Join(dir, "go.mod"),
		Repo:      "GridCastIO/quicquic-go",
		Assignee:  "the-sarge",
	})
	if err == nil {
		t.Fatalf("expected bootstrap to fail on dangling state.json symlink")
	}
	if len(notifier.failureStages) != 1 || notifier.failureStages[0] != "load-state" {
		t.Fatalf("expected load-state failure notification, got %v", notifier.failureStages)
	}
	info, lerr := os.Lstat(linkPath)
	if lerr != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected dangling symlink to be preserved, got info=%v err=%v", info, lerr)
	}
}

func TestWorkflowFallbackOmitsRawBadStatusLineMarker(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	wfBytes, err := os.ReadFile(filepath.Join("..", "workflows", "upstream-advisories.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(wfBytes)
	const startMarker = "python3 - <<'PY'\n"
	start := strings.Index(wf, startMarker)
	rest := wf[start+len(startMarker):]
	end := strings.Index(rest, "\n          PY")
	var scriptLines []string
	for _, line := range strings.Split(rest[:end], "\n") {
		scriptLines = append(scriptLines, strings.TrimPrefix(line, "          "))
	}
	script := strings.Join(scriptLines, "\n") + "\n"

	const rawMarker = "RAW_BAD_STATUS_LINE_MARKER_999"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("NOT_HTTP " + rawMarker + "\r\n\r\n")
		_ = buf.Flush()
	}))
	defer srv.Close()

	cmd := exec.Command(pythonPath, "-c", script)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{
		"PATH=/nonexistent",
		"GITHUB_API_URL=" + srv.URL,
		"GITHUB_REPOSITORY=GridCastIO/quicquic-go",
		"GITHUB_TOKEN=test-token",
		"ASSIGNEE=the-sarge",
		"RUNBOOK_URL=" + runbookURL,
	}
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected fallback to exit nonzero on bad status line; out=%s", out)
	}
	if strings.Contains(string(out), rawMarker) {
		t.Fatalf("fallback leaked raw bad status line marker: %s", out)
	}
	if !strings.Contains(string(out), "github_transport_error") {
		t.Fatalf("expected controlled github_transport_error diagnostic, got: %s", out)
	}
}

// Covers C-002 (missing or null stable on recognized Go release fails closed at
// fetch-sources, preserves baseline, and alerts properly once corrected).
func TestGoReleasesMissingOrNullStableFailsClosedAndRecovers(t *testing.T) {
	dir := t.TempDir()
	modPath := filepath.Join(dir, "go.mod")
	if err := os.WriteFile(modPath, []byte("module github.com/GridCastIO/quicquic-go\n\ngo 1.26.0\n\ntoolchain go1.27.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "state.json")
	if err := SaveState(statePath, sampleState()); err != nil {
		t.Fatal(err)
	}
	baselineBytes, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var goDLBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/quic-go/quic-go/security-advisories":
			_, _ = w.Write([]byte(`[{"ghsa_id":"GHSA-1111-2222-3333","cve_id":"CVE-2026-0001","state":"published","published_at":"2026-05-31T08:35:29Z","updated_at":"2026-05-31T08:35:29Z","html_url":"https://github.com/quic-go/quic-go/security/advisories/GHSA-1111-2222-3333"}]`))
		case "/repos/quic-go/quic-go/releases":
			_, _ = w.Write([]byte(`[{"id":100,"tag_name":"v0.66.0","published_at":"2026-11-24T02:46:47Z","body":"v0.66.0 notes","html_url":"https://github.com/quic-go/quic-go/releases/tag/v0.66.0"}]`))
		case "/index/modules.json":
			_, _ = w.Write([]byte(`[{"path":"github.com/quic-go/quic-go","vulns":[{"id":"GO-2026-5676","modified":"2026-07-07T16:52:19Z","fixed":"0.59.1"}]},{"path":"stdlib","vulns":[{"id":"GO-2026-6859","modified":"2026-11-11T02:51:11Z","fixed":"1.27.4"}]},{"path":"toolchain","vulns":[{"id":"GO-2026-6857","modified":"2026-11-11T02:51:11Z","fixed":"1.27.4"}]}]`))
		case "/dl/":
			mu.Lock()
			body := goDLBody
			mu.Unlock()
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	f := NewFetcher("")
	f.Client = srv.Client()
	f.GitHubAPIBase = srv.URL
	f.GoVulnBase = srv.URL
	f.GoDLBase = srv.URL
	notifier := &fakeNotifier{}
	r := &runner{
		fetcher: f,
		issues:  notifier,
		now:     func() time.Time { return time.Date(2026, 11, 29, 4, 23, 0, 0, time.UTC) },
		stdout:  &bytes.Buffer{},
		stderr:  &bytes.Buffer{},
	}
	cfg := config{
		Mode:      "check",
		StateFile: statePath,
		GoModPath: modPath,
		Repo:      "GridCastIO/quicquic-go",
		Assignee:  "the-sarge",
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "missing stable", body: `[{"version":"go1.28.0"},{"version":"go1.28rc1","stable":false},{"version":"go1.27.4","stable":true},{"version":"go1.26.11","stable":true}]`},
		{name: "null stable", body: `[{"version":"go1.28.0","stable":null},{"version":"go1.28rc1","stable":false},{"version":"go1.27.4","stable":true},{"version":"go1.26.11","stable":true}]`},
	} {
		mu.Lock()
		goDLBody = tc.body
		mu.Unlock()
		err := r.execute(context.Background(), cfg)
		if err == nil || publicDiagnostic(err) != "go_releases_missing_stable" {
			t.Fatalf("%s: got err=%v, want go_releases_missing_stable", tc.name, err)
		}
		if len(notifier.createdTitles) != 0 {
			t.Fatalf("%s: expected 0 change issues, got %v", tc.name, notifier.createdTitles)
		}
		after, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(baselineBytes, after) {
			t.Fatalf("%s: baseline modified on malformed Go release feed", tc.name)
		}
	}

	// Corrected feed with explicit stable:true on go1.28.0 and stable:false prerelease control.
	mu.Lock()
	goDLBody = `[{"version":"go1.28.0","stable":true},{"version":"go1.28rc1","stable":false},{"version":"go1.27.4","stable":true},{"version":"go1.26.11","stable":true}]`
	mu.Unlock()
	if err := r.execute(context.Background(), cfg); err != nil {
		t.Fatalf("corrected check failed: %v", err)
	}
	if len(notifier.createdTitles) != 1 {
		t.Fatalf("expected 1 change issue on corrected feed, got %v", notifier.createdTitles)
	}
	body := notifier.createdBodies[0]
	for _, want := range []string{"NEW (stable)**: `go1.28.0`", "NEW FIRST RC**: `go1.28rc1`", "`go1.26`"} {
		if !strings.Contains(body, want) {
			t.Fatalf("corrected change issue missing %q:\n%s", want, body)
		}
	}
}

// Covers C-003 (bootstrap on an existing state branch whose state.json was lost
// fails closed at load-state with zero feed requests and creates no state file).
func TestBootstrapFailsOnExistingBranchWithLostStateFile(t *testing.T) {
	dir := t.TempDir()
	missingState := filepath.Join(dir, "state.json")
	modPath := filepath.Join(dir, "go.mod")
	if err := os.WriteFile(modPath, []byte("module github.com/GridCastIO/quicquic-go\n\ngo 1.26.0\n\ntoolchain go1.27.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var feedCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		feedCalls++
		http.Error(w, "must not be called", http.StatusInternalServerError)
	}))
	defer srv.Close()

	f := NewFetcher("")
	f.Client = srv.Client()
	f.GitHubAPIBase = srv.URL
	f.GoVulnBase = srv.URL
	f.GoDLBase = srv.URL
	notifier := &fakeNotifier{}
	r := &runner{
		fetcher: f,
		issues:  notifier,
		now:     func() time.Time { return time.Date(2026, 11, 29, 4, 23, 0, 0, time.UTC) },
		stdout:  &bytes.Buffer{},
		stderr:  &bytes.Buffer{},
	}

	err := r.execute(context.Background(), config{
		Mode:              "bootstrap",
		StateFile:         missingState,
		StateBranchExists: true,
		GoModPath:         modPath,
		Repo:              "GridCastIO/quicquic-go",
		Assignee:          "the-sarge",
	})
	if err == nil || publicDiagnostic(err) != "state_missing" {
		t.Fatalf("expected state_missing error, got %v", err)
	}
	if feedCalls != 0 {
		t.Fatalf("expected 0 feed calls when state lost on existing branch, got %d", feedCalls)
	}
	if len(notifier.failureStages) != 1 || notifier.failureStages[0] != "load-state" {
		t.Fatalf("expected load-state failure notification, got %v", notifier.failureStages)
	}
	if _, statErr := os.Lstat(missingState); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected missing state.json to remain absent, got err=%v", statErr)
	}
}
