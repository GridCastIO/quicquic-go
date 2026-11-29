package main

import (
	"fmt"
	"slices"
	"strings"
)

const (
	failureIssueMarker = "<!-- upstream-advisory-watch:failure -->"
	testIssueMarker    = "<!-- upstream-advisory-watch:test -->"
	changeIssueMarker  = "<!-- upstream-advisory-watch:change -->"
	runbookURL         = "https://github.com/GridCastIO/quicquic-go/blob/main/docs/runbooks/upstream-advisories.md"
)

// DiffResult summarizes all new or changed public items between two watch snapshots.
type DiffResult struct {
	NewAdvisories       []AdvisoryRecord
	UpdatedAdvisories   []AdvisoryRecord
	NewReleases         []ReleaseRecord
	UpdatedReleases     []ReleaseRecord
	NewGoVulns          []GoVulnRecord
	UpdatedGoVulns      []GoVulnRecord
	NewFirstGoRCs       []GoReleaseRecord
	NewGoReleases       []GoReleaseRecord
	NewOutOfWindowGo    []string
	SupportedGoFamilies []string
	RepoGoFamilies      []string
}

// HasChanges reports whether any monitored source introduced a new or changed
// item or a repository Go family newly left Go's security-support window.
func (d *DiffResult) HasChanges() bool {
	if d == nil {
		return false
	}
	return len(d.NewAdvisories) > 0 ||
		len(d.UpdatedAdvisories) > 0 ||
		len(d.NewReleases) > 0 ||
		len(d.UpdatedReleases) > 0 ||
		len(d.NewGoVulns) > 0 ||
		len(d.UpdatedGoVulns) > 0 ||
		len(d.NewFirstGoRCs) > 0 ||
		len(d.NewGoReleases) > 0 ||
		len(d.NewOutOfWindowGo) > 0
}

// Diff compares prev against curr and returns deterministically sorted changes.
func Diff(prev, curr *WatchState) *DiffResult {
	res := &DiffResult{
		SupportedGoFamilies: slices.Clone(curr.GoSupportWindow.SupportedGoFamilies),
		RepoGoFamilies:      slices.Clone(curr.GoSupportWindow.RepoFamilies),
	}

	for id, cur := range curr.UpstreamAdvisories {
		old, existed := prev.UpstreamAdvisories[id]
		if !existed {
			res.NewAdvisories = append(res.NewAdvisories, cur)
		} else if old != cur {
			res.UpdatedAdvisories = append(res.UpdatedAdvisories, cur)
		}
	}
	slices.SortFunc(res.NewAdvisories, func(a, b AdvisoryRecord) int { return strings.Compare(a.GHSAID, b.GHSAID) })
	slices.SortFunc(res.UpdatedAdvisories, func(a, b AdvisoryRecord) int { return strings.Compare(a.GHSAID, b.GHSAID) })

	for key, cur := range curr.UpstreamReleases {
		old, existed := prev.UpstreamReleases[key]
		if !existed {
			res.NewReleases = append(res.NewReleases, cur)
		} else if old != cur {
			res.UpdatedReleases = append(res.UpdatedReleases, cur)
		}
	}
	slices.SortFunc(res.NewReleases, func(a, b ReleaseRecord) int { return strings.Compare(a.TagName, b.TagName) })
	slices.SortFunc(res.UpdatedReleases, func(a, b ReleaseRecord) int { return strings.Compare(a.TagName, b.TagName) })

	for key, cur := range curr.GoVulnEntries {
		old, existed := prev.GoVulnEntries[key]
		if !existed {
			res.NewGoVulns = append(res.NewGoVulns, cur)
		} else if old != cur {
			res.UpdatedGoVulns = append(res.UpdatedGoVulns, cur)
		}
	}
	cmpVuln := func(a, b GoVulnRecord) int {
		if c := strings.Compare(a.Module, b.Module); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	}
	slices.SortFunc(res.NewGoVulns, cmpVuln)
	slices.SortFunc(res.UpdatedGoVulns, cmpVuln)

	for ver, cur := range curr.GoReleases {
		if _, existed := prev.GoReleases[ver]; existed {
			continue
		}
		if cur.IsFirstRC {
			res.NewFirstGoRCs = append(res.NewFirstGoRCs, cur)
		} else {
			res.NewGoReleases = append(res.NewGoReleases, cur)
		}
	}
	cmpGoRel := func(a, b GoReleaseRecord) int { return strings.Compare(a.Version, b.Version) }
	slices.SortFunc(res.NewFirstGoRCs, cmpGoRel)
	slices.SortFunc(res.NewGoReleases, cmpGoRel)

	prevOut := make(map[string]struct{}, len(prev.GoSupportWindow.OutOfWindowFamilies))
	for _, fam := range prev.GoSupportWindow.OutOfWindowFamilies {
		prevOut[fam] = struct{}{}
	}
	for _, fam := range curr.GoSupportWindow.OutOfWindowFamilies {
		if _, alreadyAlerted := prevOut[fam]; !alreadyAlerted {
			res.NewOutOfWindowGo = append(res.NewOutOfWindowGo, fam)
		}
	}
	slices.SortFunc(res.NewOutOfWindowGo, compareGoFamilyDesc)

	return res
}

// RenderChangeIssue formats a public-identifier-only GitHub issue for detected
// upstream advisory, release, Go vulnerability, RC, or support-window changes.
func RenderChangeIssue(d *DiffResult, checkedAt, runURL string) (string, string) {
	var categories []string
	if len(d.NewAdvisories)+len(d.UpdatedAdvisories) > 0 {
		categories = append(categories, "upstream advisories")
	}
	if len(d.NewReleases)+len(d.UpdatedReleases) > 0 {
		categories = append(categories, "upstream releases")
	}
	if len(d.NewGoVulns)+len(d.UpdatedGoVulns) > 0 {
		categories = append(categories, "Go vulns")
	}
	if len(d.NewFirstGoRCs) > 0 {
		categories = append(categories, "new Go RC1")
	}
	if len(d.NewGoReleases) > 0 {
		categories = append(categories, "Go releases")
	}
	if len(d.NewOutOfWindowGo) > 0 {
		categories = append(categories, "Go support window")
	}
	datePrefix := checkedAt
	if len(datePrefix) >= 10 {
		datePrefix = datePrefix[:10]
	}
	title := fmt.Sprintf("Upstream advisory watch (%s): %s", datePrefix, strings.Join(categories, ", "))

	var b strings.Builder
	b.WriteString(changeIssueMarker + "\n\n")
	fmt.Fprintf(&b, "Automated daily check under [`docs/runbooks/upstream-advisories.md`](%s) detected public upstream changes requiring assessment. This issue contains only public identifiers and links; keep any unpublished vulnerability analysis private.\n\n", runbookURL)

	if len(d.NewAdvisories) > 0 || len(d.UpdatedAdvisories) > 0 {
		b.WriteString("## Upstream `quic-go` security advisories\n\n")
		for _, a := range d.NewAdvisories {
			writeAdvisoryBullet(&b, "NEW", a)
		}
		for _, a := range d.UpdatedAdvisories {
			writeAdvisoryBullet(&b, "UPDATED", a)
		}
		b.WriteString("\n")
	}

	if len(d.NewReleases) > 0 || len(d.UpdatedReleases) > 0 {
		b.WriteString("## Upstream `quic-go` releases\n\n")
		for _, r := range d.NewReleases {
			writeReleaseBullet(&b, "NEW", r)
		}
		for _, r := range d.UpdatedReleases {
			writeReleaseBullet(&b, "UPDATED", r)
		}
		b.WriteString("\n")
	}

	if len(d.NewGoVulns) > 0 || len(d.UpdatedGoVulns) > 0 {
		b.WriteString("## Go Vulnerability Database (`vuln.go.dev`)\n\n")
		for _, v := range d.NewGoVulns {
			writeGoVulnBullet(&b, "NEW", v)
		}
		for _, v := range d.UpdatedGoVulns {
			writeGoVulnBullet(&b, "UPDATED", v)
		}
		b.WriteString("\n")
	}

	if len(d.NewFirstGoRCs) > 0 || len(d.NewGoReleases) > 0 {
		b.WriteString("## Go releases and release candidates\n\n")
		for _, r := range d.NewFirstGoRCs {
			fmt.Fprintf(&b, "- **NEW FIRST RC**: `%s` — https://go.dev/dl/#%s\n", r.Version, r.Version)
		}
		for _, r := range d.NewGoReleases {
			if r.Stable {
				fmt.Fprintf(&b, "- **NEW (stable)**: `%s` — https://go.dev/doc/devel/release#%s\n", r.Version, r.Version)
			} else {
				fmt.Fprintf(&b, "- **NEW (prerelease)**: `%s` — https://go.dev/dl/#%s\n", r.Version, r.Version)
			}
		}
		b.WriteString("\n")
	}

	if len(d.NewOutOfWindowGo) > 0 {
		b.WriteString("## Go security-support window alert\n\n")
		fmt.Fprintf(&b, "- Repository Go families outside Go's two latest stable families (%s): `%s`\n",
			strings.Join(d.SupportedGoFamilies, ", "),
			strings.Join(d.NewOutOfWindowGo, "`, `"))
		fmt.Fprintf(&b, "- Repository declared families (`go.mod`): `%s`\n\n", strings.Join(d.RepoGoFamilies, "`, `"))
	}

	b.WriteString("## Next steps\n\n")
	fmt.Fprintf(&b, "- Assess applicability against current `GridCastIO/quicquic-go` code per [`docs/runbooks/upstream-advisories.md`](%s).\n", runbookURL)
	if runURL != "" {
		fmt.Fprintf(&b, "- Workflow run: %s\n", runURL)
	}
	return title, b.String()
}

func writeAdvisoryBullet(b *strings.Builder, status string, a AdvisoryRecord) {
	cve := ""
	if a.CVEID != "" {
		cve = fmt.Sprintf(" (%s)", a.CVEID)
	}
	fmt.Fprintf(b, "- **%s**: [%s](%s)%s — updated `%s`\n", status, a.GHSAID, a.HTMLURL, cve, a.UpdatedAt)
}

func writeReleaseBullet(b *strings.Builder, status string, r ReleaseRecord) {
	pre := ""
	if r.Prerelease {
		pre = " [prerelease]"
	}
	fmt.Fprintf(b, "- **%s**: [%s](%s)%s — published `%s`\n", status, r.TagName, r.HTMLURL, pre, r.PublishedAt)
}

func writeGoVulnBullet(b *strings.Builder, status string, v GoVulnRecord) {
	fixed := ""
	if v.Fixed != "" {
		fixed = fmt.Sprintf(", fixed `%s`", v.Fixed)
	}
	fmt.Fprintf(b, "- **%s**: [`%s`](https://pkg.go.dev/vuln/%s) (`%s`%s, modified `%s`)\n", status, v.ID, v.ID, v.Module, fixed, v.Modified)
}

// RenderFailureIssue formats a public-safe monitoring-failure notification.
func RenderFailureIssue(stage, errClass, checkedAt, runURL string) (string, string) {
	title := "Upstream advisory watch: monitoring failure"
	var b strings.Builder
	b.WriteString(failureIssueMarker + "\n\n")
	fmt.Fprintf(&b, "The daily upstream-advisory monitoring workflow failed during `%s` at `%s`.\n\n", sanitizeSingleLine(stage), checkedAt)
	fmt.Fprintf(&b, "- **Diagnostic:** `%s`\n", sanitizeSingleLine(errClass))
	if runURL != "" {
		fmt.Fprintf(&b, "- **Workflow run:** %s\n", runURL)
	}
	fmt.Fprintf(&b, "- **Runbook:** [`docs/runbooks/upstream-advisories.md`](%s)\n", runbookURL)
	b.WriteString("\nWatch state was not advanced past this failure. Investigate the run log and restore monitoring.\n")
	return title, b.String()
}

// RenderFailureComment formats an update comment appended to an already-open
// monitoring-failure issue so multi-day outages do not create duplicate issues.
func RenderFailureComment(stage, errClass, checkedAt, runURL string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Monitoring failure persisted during `%s` at `%s`.\n\n", sanitizeSingleLine(stage), checkedAt)
	fmt.Fprintf(&b, "- **Diagnostic:** `%s`\n", sanitizeSingleLine(errClass))
	if runURL != "" {
		fmt.Fprintf(&b, "- **Workflow run:** %s\n", runURL)
	}
	return b.String()
}

// RenderTestNotificationIssue formats the enablement test notification issue.
func RenderTestNotificationIssue(checkedAt, runURL string) (string, string) {
	title := "Upstream advisory watch: enablement test notification"
	var b strings.Builder
	b.WriteString(testIssueMarker + "\n\n")
	fmt.Fprintf(&b, "This is a manual enablement test notification from the daily upstream-advisory monitoring workflow at `%s`.\n\n", checkedAt)
	b.WriteString("- Watch state was **not** modified by this test.\n")
	b.WriteString("- Contains only public metadata; close this issue after confirming delivery.\n")
	if runURL != "" {
		fmt.Fprintf(&b, "- **Workflow run:** %s\n", runURL)
	}
	return title, b.String()
}

func sanitizeSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}
