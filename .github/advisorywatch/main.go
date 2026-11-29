package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

type config struct {
	Mode           string
	StateFile      string
	GoModPath      string
	Repo           string
	Assignee       string
	RunURL         string
	DryRun         bool
	FailureStage   string
	FailureMessage string
	OutputFile     string // optional GITHUB_OUTPUT file path for failure-notified marker
}

type notifier interface {
	CreateIssue(ctx context.Context, title, body, assignee string) (int, string, error)
	NotifyFailure(ctx context.Context, stage, errClass, checkedAt, runURL, assignee string) (int, string, error)
}

type runner struct {
	fetcher *Fetcher
	issues  notifier
	now     func() time.Time
	stdout  io.Writer
	stderr  io.Writer
}

func main() {
	cfg := config{}
	flag.StringVar(&cfg.Mode, "mode", "check", "execution mode: check, bootstrap, test-notification, or report-failure")
	flag.StringVar(&cfg.StateFile, "state-file", "state.json", "path to the durable watch state JSON file")
	flag.StringVar(&cfg.GoModPath, "go-mod", "go.mod", "path to the repository go.mod file")
	flag.StringVar(&cfg.Repo, "repo", envOrDefault("GITHUB_REPOSITORY", "GridCastIO/quicquic-go"), "target GitHub repository (owner/repo)")
	flag.StringVar(&cfg.Assignee, "assignee", "the-sarge", "GitHub username assigned to notification issues")
	flag.StringVar(&cfg.RunURL, "run-url", defaultRunURL(), "workflow run URL included in issue bodies")
	flag.BoolVar(&cfg.DryRun, "dry-run", false, "do not create GitHub issues or write state")
	flag.StringVar(&cfg.FailureStage, "failure-stage", "workflow", "stage label for report-failure mode")
	flag.StringVar(&cfg.FailureMessage, "failure-message", "", "public error class for report-failure mode")
	flag.StringVar(&cfg.OutputFile, "github-output", os.Getenv("GITHUB_OUTPUT"), "optional path to write key=value outputs")
	flag.Parse()

	token := os.Getenv("GITHUB_TOKEN")
	r := &runner{
		fetcher: NewFetcher(token),
		issues:  NewIssueClient(cfg.Repo, token),
		now:     func() time.Time { return time.Now().UTC() },
		stdout:  os.Stdout,
		stderr:  os.Stderr,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	if err := r.execute(ctx, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", publicDiagnostic(err))
		os.Exit(1)
	}
}

func (r *runner) execute(ctx context.Context, cfg config) error {
	now := r.now().UTC()
	checkedAt := now.Format(time.RFC3339)

	switch cfg.Mode {
	case "test-notification":
		title, body := RenderTestNotificationIssue(checkedAt, cfg.RunURL)
		if cfg.DryRun {
			fmt.Fprintf(r.stdout, "[dry-run] would create test notification issue: %s\n", title)
			return nil
		}
		num, htmlURL, err := r.issues.CreateIssue(ctx, title, body, cfg.Assignee)
		if err != nil {
			return err
		}
		fmt.Fprintf(r.stdout, "created test notification issue #%d: %s\n", num, htmlURL)
		return nil

	case "report-failure":
		msg := strings.TrimSpace(cfg.FailureMessage)
		if msg == "" {
			msg = "workflow_step_failed"
		}
		if cfg.DryRun {
			fmt.Fprintf(r.stdout, "[dry-run] would report failure (%s): %s\n", cfg.FailureStage, msg)
			return nil
		}
		num, htmlURL, err := r.issues.NotifyFailure(ctx, cfg.FailureStage, msg, checkedAt, cfg.RunURL, cfg.Assignee)
		if err != nil {
			return err
		}
		r.recordOutput(cfg.OutputFile, "failure_notified", "true")
		fmt.Fprintf(r.stdout, "reported monitoring failure on issue #%d: %s\n", num, htmlURL)
		return nil

	case "bootstrap":
		// Bootstrap initializes an absent baseline only: inspect existing state
		// before fetching so a manual rerun can never absorb pending advisories.
		if _, statErr := os.Stat(cfg.StateFile); statErr == nil {
			if _, loadErr := LoadState(cfg.StateFile); loadErr != nil {
				r.notifyFailureBestEffort(ctx, cfg, "load-state", loadErr, checkedAt)
				return loadErr
			}
			fmt.Fprintf(r.stdout, "watch state already initialized at %s; preserving existing baseline\n", cfg.StateFile)
			return nil
		} else if !errors.Is(statErr, os.ErrNotExist) {
			loadErr := newPublicError("state_unreadable", statErr)
			r.notifyFailureBestEffort(ctx, cfg, "load-state", loadErr, checkedAt)
			return loadErr
		}

		curr, err := r.fetcher.FetchSnapshot(ctx, now, cfg.GoModPath)
		if err != nil {
			r.notifyFailureBestEffort(ctx, cfg, "bootstrap-fetch", err, checkedAt)
			return err
		}
		curr.LastChangedAt = checkedAt
		if cfg.DryRun {
			fmt.Fprintf(r.stdout, "[dry-run] bootstrap snapshot: advisories=%d releases=%d go_vulns=%d go_releases=%d supported_go=%v\n",
				len(curr.UpstreamAdvisories), len(curr.UpstreamReleases), len(curr.GoVulnEntries), len(curr.GoReleases), curr.GoSupportWindow.SupportedGoFamilies)
			return nil
		}
		if err := SaveState(cfg.StateFile, curr); err != nil {
			r.notifyFailureBestEffort(ctx, cfg, "bootstrap-save-state", err, checkedAt)
			return err
		}
		fmt.Fprintf(r.stdout, "bootstrapped watch state at %s: advisories=%d releases=%d go_vulns=%d go_releases=%d\n",
			cfg.StateFile, len(curr.UpstreamAdvisories), len(curr.UpstreamReleases), len(curr.GoVulnEntries), len(curr.GoReleases))
		return nil

	case "check":
		prev, err := LoadState(cfg.StateFile)
		if err != nil {
			r.notifyFailureBestEffort(ctx, cfg, "load-state", err, checkedAt)
			return err
		}
		curr, err := r.fetcher.FetchSnapshot(ctx, now, cfg.GoModPath)
		if err != nil {
			r.notifyFailureBestEffort(ctx, cfg, "fetch-sources", err, checkedAt)
			return err
		}
		curr.LastChangedAt = prev.LastChangedAt

		diff := Diff(prev, curr)
		if diff.HasChanges() {
			title, body := RenderChangeIssue(diff, checkedAt, cfg.RunURL)
			if cfg.DryRun {
				fmt.Fprintf(r.stdout, "[dry-run] would open change issue: %s\n%s\n", title, body)
				return nil
			}
			num, htmlURL, err := r.issues.CreateIssue(ctx, title, body, cfg.Assignee)
			if err != nil {
				r.notifyFailureBestEffort(ctx, cfg, "create-change-issue", err, checkedAt)
				return err
			}
			curr.LastChangedAt = checkedAt
			fmt.Fprintf(r.stdout, "created change notification issue #%d: %s\n", num, htmlURL)
		} else {
			fmt.Fprintf(r.stdout, "no new or changed upstream items detected at %s\n", checkedAt)
		}

		if cfg.DryRun {
			fmt.Fprintf(r.stdout, "[dry-run] would advance state file %s\n", cfg.StateFile)
			return nil
		}
		if err := SaveState(cfg.StateFile, curr); err != nil {
			r.notifyFailureBestEffort(ctx, cfg, "save-state", err, checkedAt)
			return err
		}
		return nil

	default:
		return newPublicError("invalid_mode", nil)
	}
}

func (r *runner) notifyFailureBestEffort(ctx context.Context, cfg config, stage string, cause error, checkedAt string) {
	if cfg.DryRun || r.issues == nil {
		return
	}
	diag := publicDiagnostic(cause)
	num, htmlURL, err := r.issues.NotifyFailure(ctx, stage, diag, checkedAt, cfg.RunURL, cfg.Assignee)
	if err != nil {
		fmt.Fprintf(r.stderr, "warning: failed to deliver monitoring-failure notification: %s\n", publicDiagnostic(err))
		return
	}
	r.recordOutput(cfg.OutputFile, "failure_notified", "true")
	fmt.Fprintf(r.stderr, "delivered monitoring-failure notification on issue #%d: %s\n", num, htmlURL)
}

func (r *runner) recordOutput(path, key, value string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s=%s\n", key, value)
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func defaultRunURL() string {
	server := strings.TrimRight(os.Getenv("GITHUB_SERVER_URL"), "/")
	repo := strings.TrimSpace(os.Getenv("GITHUB_REPOSITORY"))
	runID := strings.TrimSpace(os.Getenv("GITHUB_RUN_ID"))
	if server == "" || repo == "" || runID == "" {
		return ""
	}
	return fmt.Sprintf("%s/%s/actions/runs/%s", server, repo, runID)
}
