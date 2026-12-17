package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/elazarl/goproxy"
	"github.com/jarcoal/httpmock"
	"github.com/stackrox/docker-registry-client/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dependabot/proxy/internal/config"
	"github.com/dependabot/proxy/internal/oidc"
)

func TestHelmRegistryHandler(t *testing.T) {
	bigCoUser := "taylorswift"
	bigCoPassword := "s3cr3t"
	smallCoToken := "t0k3n"
	credentials := config.Credentials{
		config.Credential{
			"type":     "helm_registry",
			"registry": "helmreg.bigco.com",
			"username": bigCoUser,
			"password": bigCoPassword,
		},
		config.Credential{
			"type":     "helm_registry",
			"registry": "helmreg.smallco.com",
			"username": smallCoToken,
			"password": "",
		},
		config.Credential{
			"type":     "helm_registry",
			"url":      "https://example.com",
			"username": bigCoUser,
			"password": bigCoPassword,
		},
	}
	handler := NewHelmRegistryHandler(credentials, testOIDCClient)

	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://helmreg.bigco.com/some_chart", nil)
	req = handleRequestAndClose(handler, req, nil)
	assertHasBasicAuth(t, req, bigCoUser, bigCoPassword, "valid registry request")

	req = httptest.NewRequestWithContext(t.Context(), "GET", "https://example.com/some_chart", nil)
	req = handleRequestAndClose(handler, req, nil)
	assertHasBasicAuth(t, req, bigCoUser, bigCoPassword, "valid registry request")

	req = httptest.NewRequestWithContext(t.Context(), "GET", "https://helmreg.smallco.com/some_chart", nil)
	req = handleRequestAndClose(handler, req, nil)
	assertHasBasicAuth(t, req, smallCoToken, "", "valid registry request")

	// Missing repo subdomain
	req = httptest.NewRequestWithContext(t.Context(), "GET", "https://bigco.com/some_chart", nil)
	req = handleRequestAndClose(handler, req, nil)
	assertUnauthenticated(t, req, "different subdomain")

	// HTTP, not HTTPS
	req = httptest.NewRequestWithContext(t.Context(), "GET", "http://helmreg.bigco.com/some_chart", nil)
	req = handleRequestAndClose(handler, req, nil)
	assertUnauthenticated(t, req, "http, not https")

	// Not a GET request
	req = httptest.NewRequestWithContext(t.Context(), "POST", "https://helmreg.bigco.com/some_chart", nil)
	req = handleRequestAndClose(handler, req, nil)
	assertUnauthenticated(t, req, "post request")
}

// registerACROIDCMocks mocks GitHub OIDC, Entra ID, the ACR exchange, and an
// ACR registry that requires the token flow for path. It returns the number
// of /oauth2/exchange calls.
func registerACROIDCMocks(t *testing.T, acrHost, path string) *int {
	t.Helper()
	const tokenURL = "https://token.actions.example.com" //nolint:gosec // test URL
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", tokenURL)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")

	httpmock.RegisterResponder(http.MethodGet, tokenURL,
		httpmock.NewStringResponder(http.StatusOK, `{"count":1,"value":"github-token"}`))
	httpmock.RegisterResponder(http.MethodPost, "https://login.microsoftonline.com/acr-tenant/oauth2/v2.0/token",
		httpmock.NewStringResponder(http.StatusOK, `{"access_token":"entra-token","expires_in":3600,"token_type":"Bearer"}`))
	exchangeCalls := new(int)
	httpmock.RegisterResponder(http.MethodPost, "https://"+acrHost+"/oauth2/exchange",
		func(*http.Request) (*http.Response, error) {
			*exchangeCalls++
			return httpmock.NewStringResponse(http.StatusOK, `{"refresh_token":"acr-refresh-token"}`), nil
		})
	httpmock.RegisterResponder(http.MethodGet, "https://"+acrHost+"/oauth2/token",
		func(req *http.Request) (*http.Response, error) {
			user, pass, ok := req.BasicAuth()
			if !ok || user != oidc.ACRRefreshTokenUsername || pass != "acr-refresh-token" {
				return httpmock.NewStringResponse(http.StatusUnauthorized, `{}`), nil
			}
			return httpmock.NewStringResponse(http.StatusOK, `{"access_token":"acr-access-token"}`), nil
		})
	httpmock.RegisterResponder(http.MethodGet, "https://"+acrHost+path,
		func(req *http.Request) (*http.Response, error) {
			if req.Header.Get("Authorization") == "Bearer acr-access-token" {
				return httpmock.NewStringResponse(http.StatusOK, `{}`), nil
			}
			resp := httpmock.NewStringResponse(http.StatusUnauthorized, `{}`)
			resp.Header.Set("WWW-Authenticate",
				`Bearer realm="https://`+acrHost+`/oauth2/token",service="`+acrHost+`"`)
			return resp, nil
		})
	return exchangeCalls
}

func TestHelmRegistryHandlerAzureOIDCForACR(t *testing.T) {
	const acrHost = "myregistry.azurecr.io"
	const path = "/v2/helm/mychart/tags/list"
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	exchangeCalls := registerACROIDCMocks(t, acrHost, path)

	handler := NewHelmRegistryHandler(config.Credentials{
		{
			"type":      "helm_registry",
			"registry":  acrHost,
			"tenant-id": "acr-tenant",
			"client-id": "acr-client",
		},
	}, testOIDCClient)

	for range 2 {
		// The client's own Bearer token from an earlier challenge is replaced.
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+acrHost+path, nil)
		req.Header.Set("Authorization", "Bearer client-token")
		proxyCtx := &goproxy.ProxyCtx{}
		req = handleRequestAndClose(handler, req, proxyCtx)

		rt, ok := proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
		require.True(t, ok, "ACR OIDC credential uses the OCI token flow")
		transport := rt.transport.(*registry.BasicTransport)
		assert.Equal(t, oidc.ACRRefreshTokenUsername, transport.Username)
		assert.Equal(t, "acr-refresh-token", transport.Password)

		resp, err := proxyCtx.RoundTripper.RoundTrip(req, proxyCtx)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	}
	assert.Equal(t, 1, *exchangeCalls, "ACR refresh token is cached between requests")
}

func TestHelmRegistryHandlerAzureOIDCACRRealmMustBeRegistryOrigin(t *testing.T) {
	const acrHost = "myregistry.azurecr.io"
	const path = "/v2/helm/mychart/tags/list"
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	registerACROIDCMocks(t, acrHost, path)
	httpmock.RegisterResponder(http.MethodGet, "https://"+acrHost+path,
		func(*http.Request) (*http.Response, error) {
			resp := httpmock.NewStringResponse(http.StatusUnauthorized, `{}`)
			resp.Header.Set("WWW-Authenticate", `Bearer realm="https://other.example/token",service="`+acrHost+`"`)
			return resp, nil
		})
	realmCalls := 0
	httpmock.RegisterResponder(http.MethodGet, "https://other.example/token",
		func(*http.Request) (*http.Response, error) {
			realmCalls++
			return httpmock.NewStringResponse(http.StatusOK, `{"access_token":"stolen"}`), nil
		})

	handler := NewHelmRegistryHandler(config.Credentials{
		{
			"type":      "helm_registry",
			"registry":  acrHost,
			"tenant-id": "acr-tenant",
			"client-id": "acr-client",
		},
	}, testOIDCClient)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+acrHost+path, nil)
	proxyCtx := &goproxy.ProxyCtx{}
	req = handleRequestAndClose(handler, req, proxyCtx)
	require.NotNil(t, proxyCtx.RoundTripper)

	resp, err := proxyCtx.RoundTripper.RoundTrip(req, proxyCtx)
	if resp != nil {
		require.NoError(t, resp.Body.Close())
	}
	require.ErrorContains(t, err, "refusing to send ACR credentials")
	assert.Equal(t, 0, realmCalls, "refresh token is not sent to the challenge realm")
}

func TestHelmRegistryHandlerKeepsDockerACRTransportOnSharedHost(t *testing.T) {
	const acrHost = "myregistry.azurecr.io"
	const tokenURL = "https://token.actions.example.com" //nolint:gosec // test URL
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", tokenURL)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	httpmock.RegisterResponder(http.MethodGet, tokenURL,
		httpmock.NewStringResponder(http.StatusOK, `{"count":1,"value":"github-token"}`))
	// Each identity gets its own Entra token and ACR refresh token.
	httpmock.RegisterResponder(http.MethodPost, "https://login.microsoftonline.com/acr-tenant/oauth2/v2.0/token",
		func(req *http.Request) (*http.Response, error) {
			require.NoError(t, req.ParseForm())
			return httpmock.NewStringResponse(http.StatusOK,
				`{"access_token":"entra-`+req.PostForm.Get("client_id")+`","expires_in":3600}`), nil
		})
	httpmock.RegisterResponder(http.MethodPost, "https://"+acrHost+"/oauth2/exchange",
		func(req *http.Request) (*http.Response, error) {
			require.NoError(t, req.ParseForm())
			return httpmock.NewStringResponse(http.StatusOK,
				`{"refresh_token":"refresh-`+req.PostForm.Get("access_token")+`"}`), nil
		})

	creds := config.Credentials{
		{"type": "docker_registry", "registry": acrHost, "tenant-id": "acr-tenant", "client-id": "docker-client"},
		{"type": "helm_registry", "registry": acrHost, "tenant-id": "acr-tenant", "client-id": "helm-client"},
	}

	// The proxy runs request handlers in registration order: Docker, then Helm.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://"+acrHost+"/v2/myimage/manifests/1.2.2", nil)
	proxyCtx := &goproxy.ProxyCtx{}
	req = handleRequestAndClose(NewDockerRegistryHandler(creds, testOIDCClient, nil), req, proxyCtx)
	handleRequestAndClose(NewHelmRegistryHandler(creds, testOIDCClient), req, proxyCtx)

	rt, ok := proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	require.True(t, ok, "token flow transport is set")
	transport := rt.transport.(*registry.BasicTransport)
	assert.Equal(t, "refresh-entra-docker-client", transport.Password, "Docker identity is kept, not replaced by the Helm identity")
}
