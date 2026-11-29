package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// IssueClient manages GitHub issue notifications in the target repository.
type IssueClient struct {
	Client        *http.Client
	GitHubAPIBase string
	Repo          string // "owner/name"
	Token         string
	MaxPages      int
}

// NewIssueClient constructs a GitHub REST issue client for owner/repo.
func NewIssueClient(repo, token string) *IssueClient {
	return &IssueClient{
		Client:        &http.Client{Timeout: 30 * time.Second},
		GitHubAPIBase: defaultGitHubAPIBase,
		Repo:          repo,
		Token:         token,
		MaxPages:      10,
	}
}

func (c *IssueClient) repoSegments() (string, string, error) {
	parts := strings.Split(strings.TrimSpace(c.Repo), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", newPublicError("github_invalid_repo", nil)
	}
	return parts[0], parts[1], nil
}

func (c *IssueClient) httpClient() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *IssueClient) maxPages() int {
	if c.MaxPages > 0 {
		return c.MaxPages
	}
	return 10
}

func (c *IssueClient) doJSON(ctx context.Context, opClass, method, targetURL string, payload any, wantStatus int, out any) (http.Header, error) {
	if strings.TrimSpace(c.Token) == "" {
		return nil, newPublicError("github_missing_token", nil)
	}
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, newPublicError(opClass+"_marshal_failed", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return nil, newPublicError(opClass+"_request_build_failed", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, newPublicError(opClass+"_http_request_failed", err)
	}
	defer resp.Body.Close()

	const maxGitHubResponseBytes = 4 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubResponseBytes+1))
	if err != nil {
		return nil, newPublicError(opClass+"_read_failed", err)
	}
	if int64(len(data)) > maxGitHubResponseBytes {
		return nil, newPublicError(opClass+"_response_too_large", nil)
	}
	if resp.StatusCode != wantStatus {
		// Never copy raw HTTP error body bytes into public diagnostics.
		return nil, newPublicHTTPError(opClass+"_http_error", resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return nil, newPublicError(opClass+"_invalid_json", err)
		}
	}
	return resp.Header, nil
}

// CreateIssue opens a new GitHub issue assigned to assignee (when non-empty).
func (c *IssueClient) CreateIssue(ctx context.Context, title, body, assignee string) (int, string, error) {
	owner, repo, err := c.repoSegments()
	if err != nil {
		return 0, "", err
	}
	base := strings.TrimRight(c.GitHubAPIBase, "/")
	targetURL := fmt.Sprintf("%s/repos/%s/%s/issues", base, url.PathEscape(owner), url.PathEscape(repo))

	reqBody := map[string]any{
		"title": title,
		"body":  body,
	}
	if strings.TrimSpace(assignee) != "" {
		reqBody["assignees"] = []string{strings.TrimSpace(assignee)}
	}

	var resp struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if _, err := c.doJSON(ctx, "github_create_issue", http.MethodPost, targetURL, reqBody, http.StatusCreated, &resp); err != nil {
		return 0, "", err
	}
	return resp.Number, resp.HTMLURL, nil
}

// FindOpenFailureIssue finds an open non-PR monitoring-failure issue assigned
// to assignee whose body contains marker and whose title matches the failure title.
func (c *IssueClient) FindOpenFailureIssue(ctx context.Context, marker, title, assignee string) (int, string, bool, error) {
	owner, repo, err := c.repoSegments()
	if err != nil {
		return 0, "", false, err
	}
	base := strings.TrimRight(c.GitHubAPIBase, "/")
	q := url.Values{}
	q.Set("state", "open")
	q.Set("per_page", "100")
	if strings.TrimSpace(assignee) != "" {
		q.Set("assignee", strings.TrimSpace(assignee))
	}
	nextURL := fmt.Sprintf("%s/repos/%s/%s/issues?%s", base, url.PathEscape(owner), url.PathEscape(repo), q.Encode())

	for page := 0; nextURL != ""; page++ {
		if page >= c.maxPages() {
			return 0, "", false, newPublicError("github_list_issues_pagination_limit", nil)
		}
		var items []struct {
			Number      int    `json:"number"`
			Title       string `json:"title"`
			HTMLURL     string `json:"html_url"`
			Body        string `json:"body"`
			PullRequest any    `json:"pull_request"`
		}
		hdr, err := c.doJSON(ctx, "github_list_issues", http.MethodGet, nextURL, nil, http.StatusOK, &items)
		if err != nil {
			return 0, "", false, err
		}
		if items == nil {
			return 0, "", false, newPublicError("github_list_issues_null_page", nil)
		}
		for _, item := range items {
			if item.PullRequest != nil {
				continue
			}
			if item.Title == title && strings.Contains(item.Body, marker) {
				return item.Number, item.HTMLURL, true, nil
			}
		}
		next, err := parseSameOriginNextLink(base, hdr.Get("Link"))
		if err != nil {
			return 0, "", false, newPublicError("github_list_issues_invalid_link", err)
		}
		nextURL = next
	}
	return 0, "", false, nil
}

// CommentIssue appends a comment to an existing issue.
func (c *IssueClient) CommentIssue(ctx context.Context, number int, body string) error {
	owner, repo, err := c.repoSegments()
	if err != nil {
		return err
	}
	base := strings.TrimRight(c.GitHubAPIBase, "/")
	targetURL := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", base, url.PathEscape(owner), url.PathEscape(repo), number)
	_, err = c.doJSON(ctx, "github_comment_issue", http.MethodPost, targetURL, map[string]string{"body": body}, http.StatusCreated, nil)
	return err
}

// NotifyFailure appends a comment to an already-open matching failure issue, or
// creates a new issue only after a successful lookup confirms no match exists.
// Lookup and comment errors are returned without creating duplicate issues.
func (c *IssueClient) NotifyFailure(ctx context.Context, stage, errClass, checkedAt, runURL, assignee string) (int, string, error) {
	title, body := RenderFailureIssue(stage, errClass, checkedAt, runURL)
	num, existingURL, found, err := c.FindOpenFailureIssue(ctx, failureIssueMarker, title, assignee)
	if err != nil {
		return 0, "", err
	}
	if found {
		comment := RenderFailureComment(stage, errClass, checkedAt, runURL)
		if err := c.CommentIssue(ctx, num, comment); err != nil {
			return 0, "", err
		}
		return num, existingURL, nil
	}
	return c.CreateIssue(ctx, title, body, assignee)
}
