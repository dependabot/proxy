package handlers

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/elazarl/goproxy"
	"github.com/jarcoal/httpmock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dependabot/proxy/internal/config"
	"github.com/dependabot/proxy/internal/oidc"
)

const (
	flowACRHost  = "myregistry.azurecr.io"
	flowTagsURL  = "https://" + flowACRHost + "/v2/myimage/tags/list"
	flowTokenURL = "https://" + flowACRHost + "/oauth2/token"
)

// registerChallengingRegistry mocks a registry that asks for a bearer token and
// returns the number of registry requests.
func registerChallengingRegistry(t *testing.T) *int {
	t.Helper()
	calls := new(int)
	httpmock.RegisterResponder(http.MethodGet, flowTagsURL, func(req *http.Request) (*http.Response, error) {
		*calls++
		if req.Header.Get("Authorization") == "Bearer acr-access-token" {
			return httpmock.NewStringResponse(http.StatusOK, `{}`), nil
		}
		resp := httpmock.NewStringResponse(http.StatusUnauthorized, `{}`)
		resp.Header.Set("WWW-Authenticate",
			`Bearer realm="`+flowTokenURL+`",service="`+flowACRHost+`",scope="repository:myimage:pull,push"`)
		return resp, nil
	})
	return calls
}

func TestACRTokenFlowReturnsTokenEndpointFailure(t *testing.T) {
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	registryCalls := registerChallengingRegistry(t)
	httpmock.RegisterResponder(http.MethodGet, flowTokenURL, func(*http.Request) (*http.Response, error) {
		resp := httpmock.NewStringResponse(http.StatusTooManyRequests, `{"errors":[{"code":"TOOMANYREQUESTS"}]}`)
		resp.Header.Set("Retry-After", "30")
		return resp, nil
	})

	transport := &acrTokenFlowTransport{next: testOIDCClient.Transport, refreshToken: "acr-refresh-token", timeout: time.Second}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, flowTagsURL, nil)
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "token endpoint status is kept")
	assert.Equal(t, "30", resp.Header.Get("Retry-After"))
	assert.Contains(t, string(body), "TOOMANYREQUESTS")
	assert.Equal(t, 1, *registryCalls, "registry is not retried with an empty bearer token")
}

func TestACRTokenFlowTokenRequestHasDeadline(t *testing.T) {
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	registerChallengingRegistry(t)
	httpmock.RegisterResponder(http.MethodGet, flowTokenURL, func(req *http.Request) (*http.Response, error) {
		deadline, ok := req.Context().Deadline()
		require.True(t, ok, "token request has a deadline")
		assert.WithinDuration(t, time.Now().Add(time.Second), deadline, time.Second)
		assert.Equal(t, "repository:myimage:pull,push", req.URL.Query().Get("scope"))
		user, pass, ok := req.BasicAuth()
		require.True(t, ok)
		assert.Equal(t, oidc.ACRRefreshTokenUsername, user)
		assert.Equal(t, "acr-refresh-token", pass)
		return httpmock.NewStringResponse(http.StatusOK, `{"access_token":"acr-access-token"}`), nil
	})

	transport := &acrTokenFlowTransport{next: testOIDCClient.Transport, refreshToken: "acr-refresh-token", timeout: time.Second}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, flowTagsURL, nil)
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestACRTokenFlowCanceledRequestStopsTokenRequest(t *testing.T) {
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	registerChallengingRegistry(t)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tokenStarted := make(chan struct{})
	tokenCtxErr := make(chan error, 1)
	httpmock.RegisterResponder(http.MethodGet, flowTokenURL, func(req *http.Request) (*http.Response, error) {
		close(tokenStarted)
		select {
		case <-req.Context().Done():
			tokenCtxErr <- req.Context().Err()
			return nil, req.Context().Err()
		case <-time.After(2 * time.Second):
			tokenCtxErr <- nil
			return httpmock.NewStringResponse(http.StatusOK, `{"access_token":"acr-access-token"}`), nil
		}
	})
	go func() {
		<-tokenStarted
		cancel()
	}()

	transport := &acrTokenFlowTransport{next: testOIDCClient.Transport, refreshToken: "acr-refresh-token", timeout: time.Minute}
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, flowTagsURL, nil)
	_, err := transport.RoundTrip(req)
	require.Error(t, err)
	assert.ErrorIs(t, <-tokenCtxErr, context.Canceled, "canceling the request stops the token request")
}

func TestParseBearerChallenge(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   bearerChallenge
		ok     bool
	}{
		{
			name:   "ACR challenge with comma in scope",
			values: []string{`Bearer realm="https://r.azurecr.io/oauth2/token",service="r.azurecr.io",scope="repository:a:pull,push"`},
			want:   bearerChallenge{realm: "https://r.azurecr.io/oauth2/token", service: "r.azurecr.io", scope: "repository:a:pull,push"},
			ok:     true,
		},
		{
			name:   "lower-case scheme and spaces",
			values: []string{`bearer realm = "https://r/token" , service="r"`},
			want:   bearerChallenge{realm: "https://r/token", service: "r"},
			ok:     true,
		},
		{
			name:   "escaped quote",
			values: []string{`Bearer realm="https://r/token",scope="a\"b"`},
			want:   bearerChallenge{realm: "https://r/token", scope: `a"b`},
			ok:     true,
		},
		{
			name:   "unquoted value",
			values: []string{`Bearer realm=https://r/token,service=r`},
			want:   bearerChallenge{realm: "https://r/token", service: "r"},
			ok:     true,
		},
		{
			name:   "Basic challenge first",
			values: []string{`Basic realm="r"`, `Bearer realm="https://r/token"`},
			want:   bearerChallenge{realm: "https://r/token"},
			ok:     true,
		},
		{name: "no realm", values: []string{`Bearer service="r"`}},
		{name: "only Basic", values: []string{`Basic realm="r"`}},
		{name: "no header"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseBearerChallenge(tt.values)
			assert.Equal(t, tt.ok, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDockerRegistryHandlerACRWorksAfterTemporaryExchangeFailure(t *testing.T) {
	const tokenURL = "https://token.actions.example.com" //nolint:gosec // test URL
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", tokenURL)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	httpmock.RegisterResponder(http.MethodGet, tokenURL,
		httpmock.NewStringResponder(http.StatusOK, `{"count":1,"value":"github-token"}`))
	httpmock.RegisterResponder(http.MethodPost, "https://login.microsoftonline.com/acr-tenant/oauth2/v2.0/token",
		httpmock.NewStringResponder(http.StatusOK, `{"access_token":"entra-token","expires_in":3600}`))
	httpmock.RegisterResponder(http.MethodPost, "https://"+flowACRHost+"/oauth2/exchange",
		httpmock.NewStringResponder(http.StatusServiceUnavailable, ""))

	handler := NewDockerRegistryHandler(config.Credentials{
		{"type": "docker_registry", "registry": flowACRHost, "tenant-id": "acr-tenant", "client-id": "acr-client"},
	}, testOIDCClient, nil)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, flowTagsURL, nil)
	proxyCtx := &goproxy.ProxyCtx{}
	handleRequestAndClose(handler, req, proxyCtx)
	assert.Nil(t, proxyCtx.RoundTripper, "no token flow while ACR is unavailable")

	// ACR recovers: the next request is authenticated.
	httpmock.RegisterResponder(http.MethodPost, "https://"+flowACRHost+"/oauth2/exchange",
		httpmock.NewStringResponder(http.StatusOK, `{"refresh_token":"acr-refresh-token"}`))
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, flowTagsURL, nil)
	proxyCtx = &goproxy.ProxyCtx{}
	handleRequestAndClose(handler, req, proxyCtx)
	rt, ok := proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	require.True(t, ok, "credential is not rejected after a temporary failure")
	assert.Equal(t, "acr-refresh-token", rt.transport.(*acrTokenFlowTransport).refreshToken)
}
