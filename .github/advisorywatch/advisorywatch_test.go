package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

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
				BodySHA256:  "aaaa",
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
	want := sampleState()

	if err := SaveState(path, want); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}
	got, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState failed: %v", err)
	}
	if got.SchemaVersion != want.SchemaVersion || got.LastCheckedAt != want.LastCheckedAt {
		t.Fatalf("round-trip metadata mismatch: got %+v want %+v", got, want)
	}
	if len(got.UpstreamAdvisories) != 1 || len(got.UpstreamReleases) != 1 || len(got.GoVulnEntries) != 3 {
		t.Fatalf("round-trip counts mismatch: %+v", got)
	}
}

func TestLoadStateFailsClosed(t *testing.T) {
	dir := t.TempDir()

	t.Run("missing file", func(t *testing.T) {
		_, err := LoadState(filepath.Join(dir, "missing.json"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected os.ErrNotExist, got %v", err)
		}
	})

	cases := []struct {
		name    string
		content string
	}{
		{name: "empty", content: "   \n"},
		{name: "malformed json", content: "{bad"},
		{name: "unknown field", content: `{"schema_version":1,"last_checked_at":"2026-11-28T00:00:00Z","unexpected":true,"upstream_advisories":{},"upstream_releases":{},"go_vuln_entries":{},"go_releases":{},"go_support_window":{"supported_go_families":["go1.27","go1.26"],"repo_families":["go1.27"],"out_of_window_families":[]}}`},
		{name: "wrong schema version", content: `{"schema_version":99,"last_checked_at":"2026-11-28T00:00:00Z","upstream_advisories":{},"upstream_releases":{},"go_vuln_entries":{},"go_releases":{},"go_support_window":{"supported_go_families":["go1.27","go1.26"],"repo_families":["go1.27"],"out_of_window_families":[]}}`},
		{name: "missing required map", content: `{"schema_version":1,"last_checked_at":"2026-11-28T00:00:00Z","upstream_releases":{},"go_vuln_entries":{},"go_releases":{},"go_support_window":{"supported_go_families":["go1.27","go1.26"],"repo_families":["go1.27"],"out_of_window_families":[]}}`},
		{name: "trailing data", content: `{"schema_version":1,"last_checked_at":"2026-11-28T00:00:00Z","upstream_advisories":{},"upstream_releases":{},"go_vuln_entries":{},"go_releases":{},"go_support_window":{"supported_go_families":["go1.27","go1.26"],"repo_families":["go1.27"],"out_of_window_families":[]}} {"extra":1}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".json")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadState(p); err == nil {
				t.Fatalf("LoadState(%s) succeeded, want error", tc.name)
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

	// Ahead-of-window RC family (go1.28) must not false-alarm; older family (go1.25) must alert.
	out := computeOutOfWindowFamilies([]string{"go1.27", "go1.26"}, []string{"go1.28", "go1.27", "go1.26", "go1.25"})
	if strings.Join(out, ",") != "go1.25" {
		t.Fatalf("computeOutOfWindowFamilies got %v, want [go1.25]", out)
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
						"published_at": "2026-11-29T00:00:00Z",
						"updated_at":   "2026-11-29T00:00:00Z",
						"html_url":     "https://github.com/quic-go/quic-go/security/advisories/GHSA-2222-3333-4444",
					},
				})
				return
			}
			w.Header().Set("Link", fmt.Sprintf(`<%s/repos/quic-go/quic-go/security-advisories?per_page=100&page=2>; rel="next"`, srvURL))
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"ghsa_id":      "GHSA-1111-2222-3333",
					"cve_id":       "CVE-2026-0001",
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
	if strings.Join(snap.GoSupportWindow.SupportedGoFamilies, ",") != "go1.27,go1.26" {
		t.Fatalf("unexpected supported Go families: %v", snap.GoSupportWindow.SupportedGoFamilies)
	}
	if len(snap.GoSupportWindow.OutOfWindowFamilies) != 0 {
		t.Fatalf("expected no out-of-window Go families, got %v", snap.GoSupportWindow.OutOfWindowFamilies)
	}

	// Verify cross-origin Link header is rejected.
	if _, err := parseSameOriginNextLink("https://api.github.com", `<https://evil.example/next>; rel="next"`); err == nil {
		t.Fatalf("expected cross-origin Link header to fail")
	}

	// Verify oversized body fails closed.
	f.MaxBodyBytes = 16
	if _, err := f.FetchUpstreamReleases(context.Background()); err == nil {
		t.Fatalf("expected oversized response body to fail closed")
	}
}

func TestFetchGoVulnFailsIfWatchedModuleMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

func TestDiffAndRenderPrivacy(t *testing.T) {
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
	rel.BodySHA256 = "bbbb"
	curr.UpstreamReleases["100"] = rel
	curr.GoVulnEntries["stdlib/GO-2026-9000"] = GoVulnRecord{
		Module:   "stdlib",
		ID:       "GO-2026-9000",
		Modified: "2026-11-29T02:00:00Z",
		Fixed:    "1.27.5",
	}
	curr.GoReleases["go1.28rc1"] = GoReleaseRecord{Version: "go1.28rc1", Stable: false, IsFirstRC: true}
	curr.GoReleases["go1.28.0"] = GoReleaseRecord{Version: "go1.28.0", Stable: true}
	curr.GoSupportWindow.SupportedGoFamilies = []string{"go1.28", "go1.27"}
	curr.GoSupportWindow.OutOfWindowFamilies = []string{"go1.26"}

	diff := Diff(prev, curr)
	if !diff.HasChanges() {
		t.Fatalf("expected changes")
	}
	if len(diff.NewAdvisories) != 1 || len(diff.UpdatedReleases) != 1 || len(diff.NewGoVulns) != 1 || len(diff.NewFirstGoRCs) != 1 || len(diff.NewGoReleases) != 1 || len(diff.NewOutOfWindowGo) != 1 {
		t.Fatalf("unexpected diff counts: %+v", diff)
	}

	title, body := RenderChangeIssue(diff, curr.LastCheckedAt, "https://github.com/GridCastIO/quicquic-go/actions/runs/1")
	for _, want := range []string{
		"2026-11-29",
		"GHSA-9999-aaaa-bbbb",
		"CVE-2026-9999",
		"v0.66.0",
		"GO-2026-9000",
		"go1.28rc1",
		"go1.28.0",
		"`go1.26`",
		changeIssueMarker,
	} {
		if !strings.Contains(title+"\n"+body, want) {
			t.Fatalf("rendered change issue missing %q:\nTITLE: %s\nBODY:\n%s", want, title, body)
		}
	}

	// Second run with identical out-of-window family must not re-alert.
	diff2 := Diff(curr, curr)
	if diff2.HasChanges() {
		t.Fatalf("expected no changes on identical state, got %+v", diff2)
	}
}

func TestIssueClientFailureDeduplication(t *testing.T) {
	var mu sync.Mutex
	var createdTitles []string
	var commentedIssues []int
	openFailure := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/GridCastIO/quicquic-go/issues":
			if got := r.URL.Query().Get("assignee"); got != "the-sarge" {
				t.Errorf("expected assignee=the-sarge query filter, got %q", got)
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
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			createdTitles = append(createdTitles, req["title"].(string))
			openFailure = true
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   555,
				"html_url": "https://github.com/GridCastIO/quicquic-go/issues/555",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/GridCastIO/quicquic-go/issues/555/comments":
			commentedIssues = append(commentedIssues, 555)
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

	num1, _, err := client.NotifyFailure(context.Background(), "fetch-sources", "timeout", "2026-11-29T04:23:00Z", "", "the-sarge")
	if err != nil || num1 != 555 {
		t.Fatalf("first NotifyFailure got (%d, %v), want (555, nil)", num1, err)
	}
	num2, _, err := client.NotifyFailure(context.Background(), "fetch-sources", "timeout again", "2026-11-30T04:23:00Z", "", "the-sarge")
	if err != nil || num2 != 555 {
		t.Fatalf("second NotifyFailure got (%d, %v), want (555, nil)", num2, err)
	}
	if len(createdTitles) != 1 || len(commentedIssues) != 1 {
		t.Fatalf("expected 1 created issue and 1 deduped comment, got created=%d comments=%d", len(createdTitles), len(commentedIssues))
	}
}

type fakeNotifier struct {
	createErr     error
	createdTitles []string
	failureStages []string
	createdBodies []string
}

func (n *fakeNotifier) CreateIssue(_ context.Context, title, body, _ string) (int, string, error) {
	if n.createErr != nil {
		return 0, "", n.createErr
	}
	n.createdTitles = append(n.createdTitles, title)
	n.createdBodies = append(n.createdBodies, body)
	return len(n.createdTitles), "https://github.com/GridCastIO/quicquic-go/issues/1", nil
}

func (n *fakeNotifier) NotifyFailure(_ context.Context, stage, _, _, _, _ string) (int, string, error) {
	n.failureStages = append(n.failureStages, stage)
	return 99, "https://github.com/GridCastIO/quicquic-go/issues/99", nil
}

func TestRunnerLifecycleModesAndFailurePreservesState(t *testing.T) {
	var failUpstream bool
	var addNewRC bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failUpstream {
			http.Error(w, "upstream down", http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/repos/quic-go/quic-go/security-advisories":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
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
	curTime := time.Date(2026, 11, 29, 4, 23, 0, 0, time.UTC)
	r := &runner{
		fetcher: f,
		issues:  notifier,
		now:     func() time.Time { return curTime },
		stdout:  &bytes.Buffer{},
		stderr:  &bytes.Buffer{},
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

	// 2. Bootstrap creates state without opening a notification issue.
	cfg.Mode = "bootstrap"
	if err := r.execute(context.Background(), cfg); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	if len(notifier.createdTitles) != 0 {
		t.Fatalf("bootstrap must not create change issues, got %v", notifier.createdTitles)
	}

	// 3. Check with no upstream changes advances last_checked_at without opening an issue.
	curTime = curTime.Add(24 * time.Hour)
	cfg.Mode = "check"
	if err := r.execute(context.Background(), cfg); err != nil {
		t.Fatalf("no-change check failed: %v", err)
	}
	if len(notifier.createdTitles) != 0 {
		t.Fatalf("no-change check must not open issues, got %v", notifier.createdTitles)
	}
	stAfterNoChange, err := LoadState(stateFile)
	if err != nil || stAfterNoChange.LastCheckedAt != "2026-11-30T04:23:00Z" {
		t.Fatalf("expected advanced last_checked_at, got (%+v, %v)", stAfterNoChange, err)
	}

	// 4. Upstream failure reports failure and preserves existing state.
	failUpstream = true
	curTime = curTime.Add(24 * time.Hour)
	if err := r.execute(context.Background(), cfg); err == nil {
		t.Fatalf("expected upstream HTTP 502 to fail")
	}
	stAfterFail, err := LoadState(stateFile)
	if err != nil || stAfterFail.LastCheckedAt != "2026-11-30T04:23:00Z" {
		t.Fatalf("state must not advance on fetch failure: %+v, %v", stAfterFail, err)
	}
	failUpstream = false

	// 5. Issue creation failure on detected change leaves state unchanged so next run retries.
	addNewRC = true
	notifier.createErr = errors.New("github api 500")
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

	// 6. Retry succeeds: creates issue and advances state.
	notifier.createErr = nil
	if err := r.execute(context.Background(), cfg); err != nil {
		t.Fatalf("retry check failed: %v", err)
	}
	if len(notifier.createdTitles) != 1 || !strings.Contains(notifier.createdTitles[0], "new Go RC1") {
		t.Fatalf("expected RC1 notification issue, got %v", notifier.createdTitles)
	}
	stFinal, err := LoadState(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := stFinal.GoReleases["go1.28rc1"]; !exists {
		t.Fatalf("expected go1.28rc1 in persisted state after notification")
	}

	// 7. Test notification creates issue without mutating state.
	beforeBytes, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Mode = "test-notification"
	if err := r.execute(context.Background(), cfg); err != nil {
		t.Fatalf("test-notification failed: %v", err)
	}
	afterBytes, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("test-notification mutated state file")
	}
}
