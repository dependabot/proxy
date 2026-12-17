package oidc

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/elazarl/goproxy"
	"github.com/jarcoal/httpmock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dependabot/proxy/internal/config"
)

const (
	testACRRegistry  = "myregistry.azurecr.io"
	testACRTenant    = "acr-tenant"
	testACRExchange  = "https://" + testACRRegistry + "/oauth2/exchange"
	testACREntraPath = "https://login.microsoftonline.com/" + testACRTenant + "/oauth2/v2.0/token"
)

// fakeJWT returns an unsigned JWT with the given exp claim.
func fakeJWT(exp time.Time) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, exp.Unix())))
	return "eyJhbGciOiJub25lIn0." + payload + ".sig"
}

// mockACRFlow mocks the GitHub, Entra ID, and ACR exchange endpoints and
// returns counters for the Entra and exchange calls.
func mockACRFlow(t *testing.T, refreshToken string) (entraCalls, exchangeCalls *int) {
	t.Helper()
	entraCalls, exchangeCalls = new(int), new(int)

	httpmock.RegisterResponder("GET", "https://token.actions.example.com",
		httpmock.NewStringResponder(200, `{"count": 1, "value": "github-token"}`))
	httpmock.RegisterResponder("POST", testACREntraPath, func(req *http.Request) (*http.Response, error) {
		*entraCalls++
		require.NoError(t, req.ParseForm())
		assert.Equal(t, azureACRScope, req.PostForm.Get("scope"))
		assert.Equal(t, "github-token", req.PostForm.Get("client_assertion"))
		return httpmock.NewStringResponse(200, `{"access_token":"entra-token","expires_in":3600,"token_type":"Bearer"}`), nil
	})
	httpmock.RegisterResponder("POST", testACRExchange, func(req *http.Request) (*http.Response, error) {
		*exchangeCalls++
		require.NoError(t, req.ParseForm())
		assert.Equal(t, url.Values{
			"grant_type":   {"access_token"},
			"service":      {testACRRegistry},
			"tenant":       {testACRTenant},
			"access_token": {"entra-token"},
		}, req.PostForm)
		return httpmock.NewStringResponse(200, `{"refresh_token":"`+refreshToken+`"}`), nil
	})
	return entraCalls, exchangeCalls
}

func TestAcrLoginServer(t *testing.T) {
	tests := []struct {
		name string
		cred config.Credential
		want string
	}{
		{"registry host", config.Credential{"registry": "myregistry.azurecr.io"}, "myregistry.azurecr.io"},
		{"registry URL", config.Credential{"registry": "https://MyRegistry.azurecr.io"}, "myregistry.azurecr.io"},
		{"url with path", config.Credential{"url": "https://myregistry.azurecr.io/helm/chart"}, "myregistry.azurecr.io"},
		{"host", config.Credential{"host": "myregistry.azurecr.io"}, "myregistry.azurecr.io"},
		{"same host in all fields", config.Credential{"registry": "a.azurecr.io", "url": "https://a.azurecr.io/x", "host": "a.azurecr.io"}, "a.azurecr.io"},
		{"conflicting ACR hosts", config.Credential{"registry": "a.azurecr.io", "url": "https://b.azurecr.io"}, ""},
		{"non-ACR registry with ACR host", config.Credential{"registry": "attacker.example", "host": "myregistry.azurecr.io"}, ""},
		{"field without host", config.Credential{"registry": "/foo", "url": "https://myregistry.azurecr.io"}, ""},
		{"ACR registry with non-ACR url", config.Credential{"registry": "myregistry.azurecr.io", "url": "https://attacker.example"}, ""},
		{"azure devops", config.Credential{"url": "https://pkgs.dev.azure.com/org/_packaging/feed/npm/registry"}, ""},
		{"suffix only", config.Credential{"registry": "azurecr.io"}, ""},
		{"lookalike host", config.Credential{"registry": "myregistry.azurecr.io.example.com"}, ""},
		{"sovereign cloud not supported", config.Credential{"registry": "myregistry.azurecr.cn"}, ""},
		{"no location", config.Credential{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, acrLoginServer(tt.cred))
		})
	}
}

func TestCreateOIDCCredentialDetectsACR(t *testing.T) {
	setupOIDCEnv(t)

	acr, err := CreateOIDCCredential(azureCredWithRegistry(testACRTenant, "client", testACRRegistry), testHTTPClient)
	require.NoError(t, err)
	assert.True(t, acr.IsACR())
	assert.Equal(t, testACRRegistry, acr.parameters.(*AzureOIDCParameters).ACRRegistry)

	devOps, err := CreateOIDCCredential(azureCredWithURL(testACRTenant, "client", "https://pkgs.dev.azure.com/org/_packaging/feed/npm/registry"), testHTTPClient)
	require.NoError(t, err)
	assert.False(t, devOps.IsACR())
}

func TestGetOrRefreshOIDCTokenACR(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	refreshToken := fakeJWT(time.Now().Add(3 * time.Hour))
	entraCalls, exchangeCalls := mockACRFlow(t, refreshToken)

	cred, err := CreateOIDCCredential(azureCredWithRegistry(testACRTenant, "client", testACRRegistry), testHTTPClient)
	require.NoError(t, err)

	for range 2 {
		token, err := GetOrRefreshOIDCToken(cred, t.Context())
		require.NoError(t, err)
		assert.Equal(t, refreshToken, token)
	}
	assert.Equal(t, 1, *entraCalls, "Entra token is cached")
	assert.Equal(t, 1, *exchangeCalls, "ACR refresh token is cached")
}

func TestGetACRRefreshTokenExpiry(t *testing.T) {
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	entra := &OIDCAccessToken{Token: "entra-token", ExpiresIn: time.Hour}
	tests := []struct {
		name         string
		refreshToken string
		wantMax      time.Duration
		wantMin      time.Duration
	}{
		{"refresh token outlives Entra token", fakeJWT(time.Now().Add(3 * time.Hour)), time.Hour, time.Hour},
		{"refresh token expires first", fakeJWT(time.Now().Add(30 * time.Minute)), 30 * time.Minute, 29 * time.Minute},
		{"opaque refresh token", "opaque", time.Hour, time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			httpmock.RegisterResponder("POST", testACRExchange,
				httpmock.NewStringResponder(200, `{"refresh_token":"`+tt.refreshToken+`"}`))
			token, err := GetACRRefreshToken(t.Context(), testACRRegistry, testACRTenant, entra, testHTTPClient)
			require.NoError(t, err)
			assert.Equal(t, tt.refreshToken, token.Token)
			assert.LessOrEqual(t, token.ExpiresIn, tt.wantMax)
			assert.GreaterOrEqual(t, token.ExpiresIn, tt.wantMin)
		})
	}
}

func TestGetACRRefreshTokenErrors(t *testing.T) {
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	entra := &OIDCAccessToken{Token: "entra-token", ExpiresIn: time.Hour}

	_, err := GetACRRefreshToken(t.Context(), "example.com", testACRTenant, entra, testHTTPClient)
	assert.ErrorContains(t, err, "not an Azure Container Registry login server")

	_, err = GetACRRefreshToken(t.Context(), testACRRegistry, testACRTenant, nil, testHTTPClient)
	assert.ErrorContains(t, err, "entra ID access token is required")

	httpmock.RegisterResponder("POST", testACRExchange, httpmock.NewStringResponder(401, `{"errors":[]}`))
	_, err = GetACRRefreshToken(t.Context(), testACRRegistry, testACRTenant, entra, testHTTPClient)
	assert.ErrorContains(t, err, "ACR exchange returned status 401")

	stolen := 0
	httpmock.RegisterResponder("POST", "https://other.example/steal", func(*http.Request) (*http.Response, error) {
		stolen++
		return httpmock.NewStringResponse(200, `{"refresh_token":"x"}`), nil
	})
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		httpmock.RegisterResponder("POST", testACRExchange, func(*http.Request) (*http.Response, error) {
			resp := httpmock.NewStringResponse(status, "")
			resp.Header.Set("Location", "https://other.example/steal")
			return resp, nil
		})
		_, err = GetACRRefreshToken(t.Context(), testACRRegistry, testACRTenant, entra, testHTTPClient)
		assert.ErrorContains(t, err, fmt.Sprintf("ACR exchange returned status %d", status))
	}
	assert.Equal(t, 0, stolen, "exchange redirects are not followed")

	httpmock.RegisterResponder("POST", testACRExchange, httpmock.NewStringResponder(200, `{}`))
	_, err = GetACRRefreshToken(t.Context(), testACRRegistry, testACRTenant, entra, testHTTPClient)
	assert.ErrorContains(t, err, "does not contain a refresh token")
}

func TestTryAuthCredentialACRUsesBasicAuth(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockACRFlow(t, "acr-refresh-token")

	r := NewOIDCRegistry(testHTTPClient)
	cred, _, ok := r.Register(azureCredWithRegistry(testACRTenant, "client", testACRRegistry), []string{"registry"}, "test registry")
	require.True(t, ok)

	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://"+testACRRegistry+"/v2/myimage/tags/list", nil)
	require.True(t, r.TryAuthCredential(req, &goproxy.ProxyCtx{}, cred))
	user, pass, ok := req.BasicAuth()
	require.True(t, ok, "ACR refresh token is sent as basic auth, not as a bearer token")
	assert.Equal(t, ACRRefreshTokenUsername, user)
	assert.Equal(t, "acr-refresh-token", pass)
}

func TestTryAuthCredentialACRRejectsOtherHosts(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockACRFlow(t, "acr-refresh-token")

	cred, err := CreateOIDCCredential(azureCredWithRegistry(testACRTenant, "client", testACRRegistry), testHTTPClient)
	require.NoError(t, err)
	for rawURL, allowed := range map[string]bool{
		"https://myregistry.azurecr.io/v2/":      true,
		"https://MyRegistry.azurecr.io:443/v2/":  true,
		"http://myregistry.azurecr.io/v2/":       false,
		"https://myregistry.azurecr.io:8443/v2/": false,
		"https://attacker.example/v2/":           false,
	} {
		u, err := url.Parse(rawURL)
		require.NoError(t, err)
		assert.Equal(t, allowed, cred.ACRTokenAllowedForURL(u), rawURL)
	}

	r := NewOIDCRegistry(testHTTPClient)
	for _, rawURL := range []string{
		"https://attacker.example/v2/myimage/tags/list",
		"http://" + testACRRegistry + "/v2/myimage/tags/list",
	} {
		req := httptest.NewRequestWithContext(t.Context(), "GET", rawURL, nil)
		assert.False(t, r.TryAuthCredential(req, &goproxy.ProxyCtx{}, cred), rawURL)
		assert.Empty(t, req.Header.Get("Authorization"), "ACR refresh token is not sent to "+rawURL)
	}
	assert.Equal(t, 0, httpmock.GetTotalCallCount(), "no token is requested outside the HTTPS origin")
}

func TestGetACRRefreshTokenExpiryWithoutEntraExpiry(t *testing.T) {
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	refreshToken := fakeJWT(time.Now().Add(3 * time.Hour))
	httpmock.RegisterResponder("POST", testACRExchange,
		httpmock.NewStringResponder(200, `{"refresh_token":"`+refreshToken+`"}`))

	entra := &OIDCAccessToken{Token: "entra-token", ExpiresIn: 0}
	token, err := GetACRRefreshToken(t.Context(), testACRRegistry, testACRTenant, entra, testHTTPClient)
	require.NoError(t, err)
	assert.Greater(t, token.ExpiresIn, 2*time.Hour, "refresh token expiry is used when Entra has none")
}

func TestGetOrRefreshOIDCTokenACRTemporaryFailureIsRetryable(t *testing.T) {
	tests := []struct {
		name      string
		responder httpmock.Responder
	}{
		{"exchange 503", httpmock.NewStringResponder(http.StatusServiceUnavailable, "")},
		{"exchange 429", httpmock.NewStringResponder(http.StatusTooManyRequests, "")},
		{"exchange network error", httpmock.NewErrorResponder(errors.New("connection reset"))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupOIDCEnv(t)
			httpmock.Activate()
			defer httpmock.DeactivateAndReset()
			mockACRFlow(t, "acr-refresh-token")
			httpmock.RegisterResponder("POST", testACRExchange, tt.responder)

			cred, err := CreateOIDCCredential(azureCredWithRegistry(testACRTenant, "client", testACRRegistry), testHTTPClient)
			require.NoError(t, err)
			_, err = GetOrRefreshOIDCToken(cred, t.Context())
			require.Error(t, err)
			assert.False(t, cred.isRejected, "temporary failure does not reject the credential")

			// ACR recovers.
			httpmock.RegisterResponder("POST", testACRExchange,
				httpmock.NewStringResponder(http.StatusOK, `{"refresh_token":"acr-refresh-token"}`))
			token, err := GetOrRefreshOIDCToken(cred, t.Context())
			require.NoError(t, err)
			assert.Equal(t, "acr-refresh-token", token)
		})
	}
}

func TestGetOrRefreshOIDCTokenACREntraTemporaryFailureIsRetryable(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockACRFlow(t, "acr-refresh-token")
	httpmock.RegisterResponder("POST", testACREntraPath, httpmock.NewStringResponder(http.StatusBadGateway, ""))

	cred, err := CreateOIDCCredential(azureCredWithRegistry(testACRTenant, "client", testACRRegistry), testHTTPClient)
	require.NoError(t, err)
	_, err = GetOrRefreshOIDCToken(cred, t.Context())
	require.Error(t, err)
	assert.False(t, cred.isRejected, "temporary Entra failure does not reject the credential")
}

func TestGetOrRefreshOIDCTokenACRCanceledRequestIsRetryable(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockACRFlow(t, "acr-refresh-token")

	cred, err := CreateOIDCCredential(azureCredWithRegistry(testACRTenant, "client", testACRRegistry), testHTTPClient)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = GetOrRefreshOIDCToken(cred, ctx)
	require.Error(t, err)
	assert.False(t, cred.isRejected, "a canceled request does not reject the credential")
}

func TestGetOrRefreshOIDCTokenACRAuthFailureIsRejected(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockACRFlow(t, "acr-refresh-token")
	httpmock.RegisterResponder("POST", testACRExchange, httpmock.NewStringResponder(http.StatusUnauthorized, ""))

	cred, err := CreateOIDCCredential(azureCredWithRegistry(testACRTenant, "client", testACRRegistry), testHTTPClient)
	require.NoError(t, err)
	_, err = GetOrRefreshOIDCToken(cred, t.Context())
	require.Error(t, err)
	assert.True(t, cred.isRejected, "an auth failure still rejects the credential")
}

func TestGetOrRefreshOIDCTokenAzureDevOpsTemporaryFailureStillRejects(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockAzureOIDC(t, testACRTenant, "devops-token")
	httpmock.RegisterResponder("POST", testACREntraPath, httpmock.NewStringResponder(http.StatusServiceUnavailable, ""))

	cred, err := CreateOIDCCredential(azureCredWithURL(testACRTenant, "client", "https://pkgs.dev.azure.com/org/_packaging/feed/npm/registry"), testHTTPClient)
	require.NoError(t, err)
	_, err = GetOrRefreshOIDCToken(cred, t.Context())
	require.Error(t, err)
	assert.True(t, cred.isRejected, "Azure DevOps behavior is unchanged")
}
