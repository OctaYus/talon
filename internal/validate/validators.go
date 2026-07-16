package validate

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/octayus/talon/internal/model"
)

// tokenValidator is the common interface every self-contained (single-token)
// validator implements. AWS is handled separately because it needs a pair.
type tokenValidator interface {
	Name() string
	Validate(ctx context.Context, hc *http.Client, token string) model.Validation
}

// --- GitHub --------------------------------------------------------------

type githubValidator struct{}

func (githubValidator) Name() string { return "github" }
func (githubValidator) Validate(ctx context.Context, hc *http.Client, token string) model.Validation {
	v := model.Validation{Validator: "github"}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user", nil)
	req.Header.Set("Authorization", "token "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "talon")
	resp, err := hc.Do(req)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode == 200 {
		v.Live = true
		var u struct {
			Login string `json:"login"`
		}
		_ = json.Unmarshal(body, &u)
		v.Identity = u.Login
		v.Detail = "GET /user ok"
		return v
	}
	v.Detail = "GET /user -> HTTP " + resp.Status
	return v
}

// --- GitLab --------------------------------------------------------------

type gitlabValidator struct{}

func (gitlabValidator) Name() string { return "gitlab" }
func (gitlabValidator) Validate(ctx context.Context, hc *http.Client, token string) model.Validation {
	v := model.Validation{Validator: "gitlab"}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://gitlab.com/api/v4/user", nil)
	req.Header.Set("PRIVATE-TOKEN", token)
	resp, err := hc.Do(req)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode == 200 {
		v.Live = true
		var u struct {
			Username string `json:"username"`
		}
		_ = json.Unmarshal(body, &u)
		v.Identity = u.Username
		v.Detail = "GET /api/v4/user ok"
		return v
	}
	v.Detail = "GET /api/v4/user -> HTTP " + resp.Status
	return v
}

// --- Slack ---------------------------------------------------------------

type slackValidator struct{}

func (slackValidator) Name() string { return "slack" }
func (slackValidator) Validate(ctx context.Context, hc *http.Client, token string) model.Validation {
	v := model.Validation{Validator: "slack"}
	form := url.Values{"token": {token}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://slack.com/api/auth.test",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var r struct {
		OK    bool   `json:"ok"`
		User  string `json:"user"`
		Team  string `json:"team"`
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &r)
	if r.OK {
		v.Live = true
		v.Identity = r.Team + "/" + r.User
		v.Detail = "auth.test ok"
		return v
	}
	v.Detail = "auth.test -> " + r.Error
	return v
}

// --- Stripe --------------------------------------------------------------

type stripeValidator struct{}

func (stripeValidator) Name() string { return "stripe" }
func (stripeValidator) Validate(ctx context.Context, hc *http.Client, token string) model.Validation {
	v := model.Validation{Validator: "stripe"}
	// Read-only: retrieve account. Token is used as basic-auth username.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.stripe.com/v1/account", nil)
	req.SetBasicAuth(token, "")
	resp, err := hc.Do(req)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode == 200 {
		v.Live = true
		var a struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		}
		_ = json.Unmarshal(body, &a)
		v.Identity = a.ID
		v.Detail = "GET /v1/account ok"
		return v
	}
	v.Detail = "GET /v1/account -> HTTP " + resp.Status
	return v
}

// --- SendGrid ------------------------------------------------------------

type sendgridValidator struct{}

func (sendgridValidator) Name() string { return "sendgrid" }
func (sendgridValidator) Validate(ctx context.Context, hc *http.Client, token string) model.Validation {
	v := model.Validation{Validator: "sendgrid"}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.sendgrid.com/v3/scopes", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := hc.Do(req)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode == 200 {
		v.Live = true
		v.Detail = "GET /v3/scopes ok"
		return v
	}
	v.Detail = "GET /v3/scopes -> HTTP " + resp.Status
	return v
}
