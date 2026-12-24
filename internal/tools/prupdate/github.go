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

// Client is the thin GitHub network layer: GraphQL queries for the pull requests and a few REST calls.
type Client struct {
	HTTP       *http.Client
	APIURL     string // https://api.github.com
	GraphQLURL string // https://api.github.com/graphql
	Token      string
	Owner      string
	Repo       string
}

// ErrConflict is returned by UpdateBranch when the base cannot be merged into the head.
var ErrConflict = fmt.Errorf("merge conflict")

// ErrHeadMoved is returned by UpdateBranch when the head changed after it was read.
var ErrHeadMoved = fmt.Errorf("head moved")

func (c *Client) do(ctx context.Context, method, target string, body any, out any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if out != nil && resp.StatusCode/100 == 2 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, raw, fmt.Errorf("decode %s %s: %w", method, target, err)
		}
	}
	return resp.StatusCode, raw, nil
}

func (c *Client) repoURL(format string, args ...any) string {
	return fmt.Sprintf("%s/repos/%s/%s", strings.TrimRight(c.APIURL, "/"), c.Owner, c.Repo) + fmt.Sprintf(format, args...)
}

// UpdateBranch asks GitHub to merge the base into the pull request's branch, only if the head is still expectedSHA.
func (c *Client) UpdateBranch(ctx context.Context, number int, expectedSHA string) error {
	status, raw, err := c.do(ctx, http.MethodPut, c.repoURL("/pulls/%d/update-branch", number),
		map[string]string{"expected_head_sha": expectedSHA}, nil)
	if err != nil {
		return err
	}
	switch {
	case status == http.StatusAccepted || status/100 == 2:
		return nil
	case status == http.StatusUnprocessableEntity:
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &e)
		msg := strings.ToLower(e.Message)
		if strings.Contains(msg, "conflict") {
			return ErrConflict
		}
		if strings.Contains(msg, "head sha") || strings.Contains(msg, "expected") {
			return ErrHeadMoved
		}
		return fmt.Errorf("update-branch #%d: HTTP 422: %s", number, e.Message)
	default:
		return fmt.Errorf("update-branch #%d: HTTP %d: %s", number, status, truncate(raw))
	}
}

// AddLabel adds one label to a pull request (GitHub creates the label if it does not exist).
func (c *Client) AddLabel(ctx context.Context, number int, label string) error {
	status, raw, err := c.do(ctx, http.MethodPost, c.repoURL("/issues/%d/labels", number), map[string][]string{"labels": {label}}, nil)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return fmt.Errorf("label #%d: HTTP %d: %s", number, status, truncate(raw))
	}
	return nil
}

// RemoveLabel removes one label from a pull request. A label that is already gone is not an error.
func (c *Client) RemoveLabel(ctx context.Context, number int, label string) error {
	status, raw, err := c.do(ctx, http.MethodDelete, c.repoURL("/issues/%d/labels/%s", number, url.PathEscape(label)), nil, nil)
	if err != nil {
		return err
	}
	if status/100 != 2 && status != http.StatusNotFound {
		return fmt.Errorf("unlabel #%d: HTTP %d: %s", number, status, truncate(raw))
	}
	return nil
}

// LoadPushTime sets pr.HeadPushedAt to the time the head was pushed to its branch, from the repository activity log.
// When the log has no entry for the head yet, the value is left as it is.
func (c *Client) LoadPushTime(ctx context.Context, pr *PR) error {
	var entries []struct {
		After     string    `json:"after"`
		Timestamp time.Time `json:"timestamp"`
	}
	q := url.Values{"ref": {"refs/heads/" + pr.HeadRef}, "per_page": {"30"}}
	status, raw, err := c.do(ctx, http.MethodGet, c.repoURL("/activity")+"?"+q.Encode(), nil, &entries)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return fmt.Errorf("activity of #%d: HTTP %d: %s", pr.Number, status, truncate(raw))
	}
	for _, e := range entries {
		if e.After == pr.HeadSHA {
			pr.HeadPushedAt = e.Timestamp
			return nil
		}
	}
	return nil
}

// Comment adds one comment to a pull request.
func (c *Client) Comment(ctx context.Context, number int, body string) error {
	status, raw, err := c.do(ctx, http.MethodPost, c.repoURL("/issues/%d/comments", number), map[string]string{"body": body}, nil)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return fmt.Errorf("comment #%d: HTTP %d: %s", number, status, truncate(raw))
	}
	return nil
}

func truncate(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

const listQuery = `query($owner:String!,$name:String!,$base:String!,$cursor:String){
  repository(owner:$owner,name:$name){
    pullRequests(states:OPEN,baseRefName:$base,first:50,after:$cursor){
      pageInfo{hasNextPage endCursor}
      nodes{
        number isDraft isCrossRepository mergeStateStatus headRefOid headRefName baseRefName
        autoMergeRequest{enabledAt}
        labels(first:50){nodes{name}}
        comments(last:50){nodes{body}}
      }
    }
  }
}`

// checksQuery is built per pull request because isRequired takes the pull request number.
const checksQuery = `query($owner:String!,$name:String!,$cursor:String){
  repository(owner:$owner,name:$name){
    pullRequest(number:%d){
      commits(last:1){nodes{commit{committedDate statusCheckRollup{contexts(first:100,after:$cursor){pageInfo{hasNextPage endCursor} nodes{
        __typename
        ... on CheckRun{name status conclusion isRequired(pullRequestNumber:%d)}
        ... on StatusContext{context state isRequired(pullRequestNumber:%d)}
      }}}}}}
    }
  }
}`

type gqlResponse struct {
	Data   json.RawMessage `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func (c *Client) graphQL(ctx context.Context, query string, vars map[string]any, out any) error {
	var resp gqlResponse
	status, raw, err := c.do(ctx, http.MethodPost, c.GraphQLURL, map[string]any{"query": query, "variables": vars}, &resp)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return fmt.Errorf("graphql: HTTP %d: %s", status, truncate(raw))
	}
	if len(resp.Errors) > 0 {
		return fmt.Errorf("graphql: %s", resp.Errors[0].Message)
	}
	return json.Unmarshal(resp.Data, out)
}

// ListPRs returns the open pull requests based on base, with their labels and latest comments. Checks are not filled in;
// see LoadChecks.
func (c *Client) ListPRs(ctx context.Context, base string) ([]PR, error) {
	var prs []PR
	cursor := ""
	for page := 0; page < 20; page++ {
		vars := map[string]any{"owner": c.Owner, "name": c.Repo, "base": base}
		if cursor != "" {
			vars["cursor"] = cursor
		}
		var data struct {
			Repository struct {
				PullRequests struct {
					PageInfo struct {
						HasNextPage bool   `json:"hasNextPage"`
						EndCursor   string `json:"endCursor"`
					} `json:"pageInfo"`
					Nodes []struct {
						Number            int    `json:"number"`
						IsDraft           bool   `json:"isDraft"`
						IsCrossRepository bool   `json:"isCrossRepository"`
						MergeStateStatus  string `json:"mergeStateStatus"`
						HeadRefOid        string `json:"headRefOid"`
						BaseRefName       string `json:"baseRefName"`
						HeadRefName       string `json:"headRefName"`
						AutoMergeRequest  *struct {
							EnabledAt time.Time `json:"enabledAt"`
						} `json:"autoMergeRequest"`
						Labels   struct{ Nodes []struct{ Name string } } `json:"labels"`
						Comments struct{ Nodes []struct{ Body string } } `json:"comments"`
					} `json:"nodes"`
				} `json:"pullRequests"`
			} `json:"repository"`
		}
		if err := c.graphQL(ctx, listQuery, vars, &data); err != nil {
			return nil, err
		}
		pr := data.Repository.PullRequests
		for _, n := range pr.Nodes {
			p := PR{
				Number: n.Number, Base: n.BaseRefName, Draft: n.IsDraft, Fork: n.IsCrossRepository,
				MergeState: n.MergeStateStatus, HeadSHA: n.HeadRefOid, HeadRef: n.HeadRefName,
			}
			if n.AutoMergeRequest != nil {
				p.AutoMergeAt = n.AutoMergeRequest.EnabledAt
			}
			for _, l := range n.Labels.Nodes {
				p.Labels = append(p.Labels, l.Name)
			}
			for _, cm := range n.Comments.Nodes {
				p.Comments = append(p.Comments, cm.Body)
			}
			prs = append(prs, p)
		}
		if !pr.PageInfo.HasNextPage {
			return prs, nil
		}
		cursor = pr.PageInfo.EndCursor
	}
	return nil, fmt.Errorf("more than 1000 open pull requests: refusing to continue")
}

// LoadChecks fills in the check contexts of the head commit of pr.
func (c *Client) LoadChecks(ctx context.Context, pr *PR) error {
	type checksData = struct {
		Repository struct {
			PullRequest struct {
				Commits struct {
					Nodes []struct {
						Commit struct {
							CommittedDate     time.Time `json:"committedDate"`
							StatusCheckRollup *struct {
								Contexts struct {
									PageInfo struct {
										HasNextPage bool   `json:"hasNextPage"`
										EndCursor   string `json:"endCursor"`
									} `json:"pageInfo"`
									Nodes []struct {
										Typename   string `json:"__typename"`
										Name       string `json:"name"`
										Status     string `json:"status"`
										Conclusion string `json:"conclusion"`
										Context    string `json:"context"`
										State      string `json:"state"`
										IsRequired bool   `json:"isRequired"`
									} `json:"nodes"`
								} `json:"contexts"`
							} `json:"statusCheckRollup"`
						} `json:"commit"`
					} `json:"nodes"`
				} `json:"commits"`
			} `json:"pullRequest"`
		} `json:"repository"`
	}
	var data checksData
	q := fmt.Sprintf(checksQuery, pr.Number, pr.Number, pr.Number)
	pr.Checks = nil
	cursor := ""
	for page := 0; page < 20; page++ {
		vars := map[string]any{"owner": c.Owner, "name": c.Repo}
		if cursor != "" {
			vars["cursor"] = cursor
		}
		data = checksData{}
		if err := c.graphQL(ctx, q, vars, &data); err != nil {
			return err
		}
		more := false
		for _, n := range data.Repository.PullRequest.Commits.Nodes {
			pr.HeadPushedAt = n.Commit.CommittedDate
			roll := n.Commit.StatusCheckRollup
			if roll == nil {
				continue
			}
			for _, x := range roll.Contexts.Nodes {
				ch := Check{Required: x.IsRequired}
				if x.Typename == "StatusContext" {
					ch.Name = x.Context
					ch.State = statusState(x.State)
				} else {
					ch.Name = x.Name
					ch.State = runState(x.Status, x.Conclusion)
				}
				pr.Checks = append(pr.Checks, ch)
			}
			if roll.Contexts.PageInfo.HasNextPage {
				more, cursor = true, roll.Contexts.PageInfo.EndCursor
			}
		}
		if !more {
			return nil
		}
	}
	return fmt.Errorf("more than 2000 check contexts on #%d", pr.Number)
}

func runState(status, conclusion string) string {
	if status != "COMPLETED" {
		return CheckPending
	}
	switch conclusion {
	case "FAILURE", "TIMED_OUT", "CANCELLED", "ACTION_REQUIRED", "STARTUP_FAILURE", "STALE":
		return CheckFailure
	}
	return CheckSuccess
}

func statusState(state string) string {
	switch state {
	case "SUCCESS":
		return CheckSuccess
	case "FAILURE", "ERROR":
		return CheckFailure
	}
	return CheckPending
}
