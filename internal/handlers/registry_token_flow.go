package handlers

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

	"github.com/elazarl/goproxy"
	"github.com/stackrox/docker-registry-client/registry"

	"github.com/dependabot/proxy/internal/logging"
	"github.com/dependabot/proxy/internal/oidc"
)

// setTokenFlowRoundTripper sends req with basic auth and, on a bearer
// challenge, gets a registry token with the same username and password.
func setTokenFlowRoundTripper(
	req *http.Request,
	proxyCtx *goproxy.ProxyCtx,
	next http.RoundTripper,
	matchedPath, username, password string,
) {
	transport := &registry.BasicTransport{
		Transport: &registry.TokenTransport{
			Transport: next,
			Username:  username,
			Password:  password,
		},
		URL:      (&url.URL{Scheme: req.URL.Scheme, Host: req.URL.Host}).String() + matchedPath,
		Username: username,
		Password: password,
	}
	proxyCtx.RoundTripper = &dockerRegistryRoundTripper{
		transport: transport,
	}
}

// tryACRTokenFlow authenticates an OCI registry request with an ACR refresh
// token, through the token flow and limited to the registry's HTTPS origin.
func tryACRTokenFlow(
	req *http.Request,
	proxyCtx *goproxy.ProxyCtx,
	credential *oidc.OIDCCredential,
	next http.RoundTripper,
	timeout time.Duration,
	registryType string,
) bool {
	host := req.URL.Hostname()
	if !credential.ACRTokenAllowedForURL(req.URL) {
		logging.RequestLogf(proxyCtx, "* not sending ACR refresh token outside its HTTPS origin (host: %s)", host)
		return false
	}

	token, err := oidc.GetOrRefreshOIDCToken(credential, req.Context())
	if err != nil {
		logging.RequestLogf(proxyCtx, "* failed to get %s token via OIDC for %s: %v", credential.Provider(), host, err)
		return false
	}

	logging.RequestLogf(proxyCtx, "* authenticating %s request with OIDC ACR refresh token (host: %s)", registryType, host)
	proxyCtx.RoundTripper = &dockerRegistryRoundTripper{
		transport: &acrTokenFlowTransport{
			next:         &acrOriginTransport{next: next, credential: credential},
			refreshToken: token,
			timeout:      timeout,
		},
	}
	return true
}

// maxTokenResponseSize limits how much of a token endpoint response is read.
const maxTokenResponseSize = 1 << 20

// acrTokenFlowTransport runs the OCI token flow with an ACR refresh token. It
// replaces registry.TokenTransport for ACR: the token request keeps the
// original request's context and gets a timeout, and a failed token response
// (for example 429 with Retry-After) is returned instead of retrying the
// registry request with an empty bearer token.
type acrTokenFlowTransport struct {
	next         http.RoundTripper
	refreshToken string
	timeout      time.Duration
}

func (t *acrTokenFlowTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.SetBasicAuth(oidc.ACRRefreshTokenUsername, t.refreshToken)
	resp, err := t.next.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	challenge, ok := parseBearerChallenge(resp.Header.Values("WWW-Authenticate"))
	if !ok {
		return resp, nil
	}
	closeResponse(resp)

	token, tokenErrResp, err := t.fetchToken(req, challenge)
	if err != nil {
		return nil, err
	}
	if tokenErrResp != nil {
		return tokenErrResp, nil
	}

	req.Header.Set("Authorization", "Bearer "+token)
	return t.next.RoundTrip(req)
}

// fetchToken gets a registry access token for challenge. It returns the token
// endpoint's response when the status is not 200 OK.
func (t *acrTokenFlowTransport) fetchToken(req *http.Request, challenge bearerChallenge) (string, *http.Response, error) {
	tokenURL, err := url.Parse(challenge.realm)
	if err != nil {
		return "", nil, fmt.Errorf("invalid token realm %q: %w", challenge.realm, err)
	}
	query := tokenURL.Query()
	if challenge.service != "" {
		query.Set("service", challenge.service)
	}
	if challenge.scope != "" {
		query.Set("scope", challenge.scope)
	}
	tokenURL.RawQuery = query.Encode()

	ctx := req.Context()
	if t.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.timeout)
		defer cancel()
	}
	tokenReq, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL.String(), nil)
	if err != nil {
		return "", nil, fmt.Errorf("failed to create token request: %w", err)
	}
	tokenReq.SetBasicAuth(oidc.ACRRefreshTokenUsername, t.refreshToken)

	resp, err := t.next.RoundTrip(tokenReq)
	if err != nil {
		return "", nil, fmt.Errorf("failed to execute token request: %w", err)
	}
	// Read the body before the deadline is canceled.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseSize))
	closeResponse(resp)
	if err != nil {
		return "", nil, fmt.Errorf("failed to read token response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
		resp.Header.Del("Content-Length")
		resp.Request = req
		return "", resp, nil
	}

	var tokenResp struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", nil, fmt.Errorf("failed to parse token response: %w", err)
	}
	token := tokenResp.AccessToken
	if token == "" {
		token = tokenResp.Token
	}
	if token == "" {
		return "", nil, fmt.Errorf("token response does not contain a token")
	}
	return token, nil, nil
}

func closeResponse(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxTokenResponseSize))
	_ = resp.Body.Close()
}

type bearerChallenge struct {
	realm, service, scope string
}

// parseBearerChallenge returns the first Bearer challenge with a realm from
// WWW-Authenticate header values, for example:
// Bearer realm="https://r.azurecr.io/oauth2/token",service="r.azurecr.io",scope="repository:a:pull"
func parseBearerChallenge(values []string) (bearerChallenge, bool) {
	for _, value := range values {
		scheme, rest, _ := strings.Cut(strings.TrimSpace(value), " ")
		if !strings.EqualFold(scheme, "Bearer") {
			continue
		}
		params := parseAuthParams(rest)
		if params["realm"] == "" {
			continue
		}
		return bearerChallenge{realm: params["realm"], service: params["service"], scope: params["scope"]}, true
	}
	return bearerChallenge{}, false
}

// parseAuthParams parses comma-separated key=value pairs. Values may be
// quoted strings with backslash escapes, so they can contain commas.
func parseAuthParams(s string) map[string]string {
	params := map[string]string{}
	for {
		s = strings.TrimLeft(s, " ,")
		key, rest, ok := strings.Cut(s, "=")
		if !ok {
			return params
		}
		key = strings.ToLower(strings.TrimSpace(key))
		rest = strings.TrimLeft(rest, " ")

		var value strings.Builder
		if strings.HasPrefix(rest, `"`) {
			i := 1
			for ; i < len(rest) && rest[i] != '"'; i++ {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
				}
				value.WriteByte(rest[i])
			}
			s = rest[min(i+1, len(rest)):]
		} else {
			end := strings.IndexByte(rest, ',')
			if end < 0 {
				end = len(rest)
			}
			value.WriteString(strings.TrimSpace(rest[:end]))
			s = rest[end:]
		}
		params[key] = value.String()
	}
}

// acrOriginTransport only lets requests to the registry's HTTPS origin through.
// The token challenge realm and its redirects come from the server, so this
// keeps the ACR refresh token from going to another host or over HTTP.
type acrOriginTransport struct {
	next       http.RoundTripper
	credential *oidc.OIDCCredential
}

func (t *acrOriginTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.credential.ACRTokenAllowedForURL(req.URL) {
		return nil, fmt.Errorf("refusing to send ACR credentials to %s://%s", req.URL.Scheme, req.URL.Host)
	}
	return t.next.RoundTrip(req)
}
