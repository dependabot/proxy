package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/elazarl/goproxy"
	"github.com/jarcoal/httpmock"
	"github.com/stackrox/docker-registry-client/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dependabot/proxy/internal/config"
	"github.com/dependabot/proxy/internal/oidc"
	"github.com/dependabot/proxy/internal/testhelpers"
)

type ecrContextKey struct{}

func TestDockerRegistryHandler(t *testing.T) {
	hubUser := "solomon"
	hubPassword := "hyk35"
	bigCoUser := "taylor"
	bigCoPassword := "sw1ft"
	ecrKeyID := "AK1234567899"
	ecrSecretKey := "BigLongAWSSecretKey"
	ecrDockerUser := "AWS"
	ecrDockerPassword := "BigLongGeneratedRegistryPassword"
	credentials := config.Credentials{
		config.Credential{
			"type":     "docker_registry",
			"registry": "registry.hub.docker.com",
			"username": hubUser,
			"password": hubPassword,
		},
		config.Credential{
			"type":     "docker_registry",
			"registry": "docker.bigco.com",
			"username": bigCoUser,
			"password": bigCoPassword,
		},
		config.Credential{
			"type":     "docker_registry",
			"registry": "123456789123.dkr.ecr.us-east-2.amazonaws.com:443",
			"username": ecrKeyID,
			"password": ecrSecretKey,
		},
		config.Credential{
			"type":     "docker_registry",
			"registry": "nexus.someco.com",
			"username": hubUser,
			"password": hubPassword,
		},
		config.Credential{
			"type":     "docker_registry",
			"url":      "https://example.com:443/dependabot/core",
			"username": hubUser,
			"password": hubPassword,
		},
	}
	mockECR := &mockECRClient{user: ecrDockerUser, token: ecrDockerPassword}
	httpClient := &http.Client{Transport: &http.Transport{}, Timeout: testOIDCClient.Timeout}
	var factoryContext context.Context
	getECRClient := func(ctx context.Context, region, keyID, secretKey string, client *http.Client) (ecrClient, error) {
		factoryContext = ctx
		assert.Same(t, httpClient, client, "ECR uses the bounded handler client")
		assert.Equal(t, "us-east-2", region, "ecr region is parsed from the registry host")
		assert.Equal(t, ecrKeyID, keyID, "docker username is used as the aws access key id")
		assert.Equal(t, ecrSecretKey, secretKey, "docker password is used as the aws secret access key")
		return mockECR, nil
	}
	handler := NewDockerRegistryHandler(credentials, httpClient, getECRClient)

	// Regular private registry
	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://registry.hub.docker.com/v2/my-repo/manifests/latest", nil)
	proxyCtx := &goproxy.ProxyCtx{}
	_ = handleRequestAndClose(handler, req, proxyCtx)
	rt, ok := proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	assert.True(t, ok, "request is assigned a docker registry transport")
	trans := rt.transport.(*registry.BasicTransport)
	assert.Equal(t, hubUser, trans.Username, "correct username is set")
	assert.Equal(t, hubPassword, trans.Password, "correct password is set")

	// Registry using URL not registry key
	req = httptest.NewRequestWithContext(t.Context(), "GET", "https://example.com/v2/dependabot/core/manifests/latest", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	_ = handleRequestAndClose(handler, req, proxyCtx)
	rt, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	assert.True(t, ok, "request is assigned a docker registry transport")
	trans = rt.transport.(*registry.BasicTransport)
	assert.Equal(t, hubUser, trans.Username, "correct username is set")
	assert.Equal(t, hubPassword, trans.Password, "correct password is set")
	assert.Equal(t, "https://example.com/v2/dependabot/core", trans.URL, "URL credential keeps its matched path scope")

	for _, requestURL := range []string{
		"https://example.com:443/v2/dependabot/core-attacker/manifests/latest",
		"https://example.com/v2/dependabot%2Fcore/manifests/latest",
	} {
		req = httptest.NewRequestWithContext(t.Context(), "GET", requestURL, nil)
		proxyCtx = &goproxy.ProxyCtx{}
		_ = handleRequestAndClose(handler, req, proxyCtx)
		rt, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
		require.True(t, ok, "other repositories on the host use the host fallback")
		trans = rt.transport.(*registry.BasicTransport)
		assert.Equal(t, hubUser, trans.Username, "correct username is set")
		assert.Equal(t, "https://"+req.URL.Host+"/v2", trans.URL, "host fallback is not scoped to the configured repository")
	}

	req = httptest.NewRequestWithContext(t.Context(), "GET", "https://example.com/v2/dependabot/core/%2e%2e%2fattacker/manifests/latest", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	_ = handleRequestAndClose(handler, req, proxyCtx)
	assert.Nil(t, proxyCtx.RoundTripper, "ambiguous dot segments are not authenticated")

	// Different private registry
	req = httptest.NewRequestWithContext(t.Context(), "GET", "https://docker.bigco.com/v2/their-repo/manifests/latest", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	_ = handleRequestAndClose(handler, req, proxyCtx)
	rt, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	assert.True(t, ok, "request is assigned a docker registry transport")
	trans = rt.transport.(*registry.BasicTransport)
	assert.Equal(t, bigCoUser, trans.Username, "correct username is set")
	assert.Equal(t, bigCoPassword, trans.Password, "correct password is set")

	// ECR
	req = httptest.NewRequestWithContext(t.Context(), "GET", "https://123456789123.dkr.ecr.us-east-2.amazonaws.com", nil)
	req = req.WithContext(context.WithValue(req.Context(), ecrContextKey{}, "ecr-request"))
	proxyCtx = &goproxy.ProxyCtx{}
	req = handleRequestAndClose(handler, req, proxyCtx)
	_, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	assert.False(t, ok, "ecr request isn't assigned a docker registry transport")
	assertHasBasicAuth(t, req, ecrDockerUser, ecrDockerPassword, "has ecr credentials")
	if assert.NotNil(t, factoryContext, "client factory receives a context") {
		assert.Equal(t, "ecr-request", factoryContext.Value(ecrContextKey{}), "client factory receives request context")
	}
	if assert.NotNil(t, mockECR.requestContext, "ecr request receives a context") {
		assert.Equal(t, "ecr-request", mockECR.requestContext.Value(ecrContextKey{}), "ecr request receives request context")
	}

	// ECR, again
	req = httptest.NewRequestWithContext(t.Context(), "GET", "https://123456789123.dkr.ecr.us-east-2.amazonaws.com", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	req = handleRequestAndClose(handler, req, proxyCtx)
	_, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	assert.False(t, ok, "ecr request isn't assigned a docker registry transport")
	assertHasBasicAuth(t, req, ecrDockerUser, ecrDockerPassword, "has ecr credentials")

	// ECR, mismatch:
	req = httptest.NewRequestWithContext(t.Context(), "GET", "https://123456789123.dkr.ecr.us-east-2Xamazonaws.com", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	req = handleRequestAndClose(handler, req, proxyCtx)
	_, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	assert.False(t, ok, "ecr request isn't assigned a docker registry transport")
	assertUnauthenticated(t, req, "leaked ecr credentials")

	// Missing repo subdomain
	req = httptest.NewRequestWithContext(t.Context(), "GET", "https://bigco.com/v2/their-repo/manifests/latest", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	_ = handleRequestAndClose(handler, req, proxyCtx)
	_, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	assert.False(t, ok, "different subdomain request isn't assigned a docker registry transport")

	// HTTP, not HTTPS
	req = httptest.NewRequestWithContext(t.Context(), "GET", "http://docker.bigco.com/v2/their-repo/manifests/latest", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	_ = handleRequestAndClose(handler, req, proxyCtx)
	_, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	assert.False(t, ok, "request isn't assigned a docker registry transport")

	// Not a GET request
	req = httptest.NewRequestWithContext(t.Context(), "POST", "https://docker.bigco.com/v2/their-repo/manifests/latest", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	_ = handleRequestAndClose(handler, req, proxyCtx)
	_, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	assert.False(t, ok, "request isn't assigned a docker registry transport")

	// Nexus, BasicAuth
	req = httptest.NewRequestWithContext(t.Context(), "GET", "https://nexus.someco.com/v2/a-repo/manifests/latest", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	_ = handleRequestAndClose(handler, req, proxyCtx)
	rt, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	assert.True(t, ok, "request is assigned a docker registry transport")
	trans = rt.transport.(*registry.BasicTransport)
	assert.Equal(t, hubUser, trans.Username, "correct username is set")
	assert.Equal(t, hubPassword, trans.Password, "correct password is set")
	assert.Equal(t, "https://nexus.someco.com", trans.URL, "correct URL is set")
}

func TestDockerRegistryHandlerProxyOnlyCredentials(t *testing.T) {
	transport := &recordingECRTransport{}
	client := &http.Client{Transport: transport, Timeout: testOIDCClient.Timeout}
	handler := NewDockerRegistryHandler(config.Credentials{
		{
			"type":       "docker_registry",
			"registry":   "ghcr.io",
			"username":   "x-access-token",
			"password":   "automatic-token",
			"proxy-only": true,
		},
		{
			"type":     "docker_registry",
			"registry": "ghcr.io",
			"url":      "https://ghcr.io/dependabot/core",
			"username": "explicit-user",
			"password": "explicit-token",
		},
	}, client, nil)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ghcr.io/v2/other/image/manifests/latest", nil)
	proxyCtx := &goproxy.ProxyCtx{}
	handleRequestAndClose(handler, req, proxyCtx)
	rt, ok := proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	require.True(t, ok, "automatic credential configures challenge transport")
	trans := rt.transport.(*registry.BasicTransport)
	assert.Equal(t, "x-access-token", trans.Username)
	assert.Equal(t, "automatic-token", trans.Password)
	assert.Equal(t, "https://ghcr.io/v2", trans.URL)

	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://ghcr.io/token?service=ghcr.io&scope=repository:private/package:pull", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	req = handleRequestAndClose(handler, req, proxyCtx)
	assert.Nil(t, proxyCtx.RoundTripper, "automatic credential is not applied directly to the token endpoint")
	assertUnauthenticated(t, req, "automatic credential is not applied directly to the token endpoint")

	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ghcr.io/v2/other/image/manifests/latest", nil)
	req.SetBasicAuth(authorizationPlaceholder, "placeholder-password")
	proxyCtx = &goproxy.ProxyCtx{}
	handleRequestAndClose(handler, req, proxyCtx)
	require.NotNil(t, proxyCtx.RoundTripper)
	resp, err := proxyCtx.RoundTripper.RoundTrip(req, proxyCtx)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assertHasBasicAuth(t, req, "x-access-token", "automatic-token", "challenge transport replaces placeholder auth")

	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ghcr.io/v2/other/image/manifests/latest", nil)
	req.SetBasicAuth("caller", "caller-token")
	proxyCtx = &goproxy.ProxyCtx{}
	req = handleRequestAndClose(handler, req, proxyCtx)
	assertHasBasicAuth(t, req, "caller", "caller-token", "automatic credential preserves genuine auth")
	assert.Nil(t, proxyCtx.RoundTripper)

	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ghcr.io/v2/dependabot/core/manifests/latest", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	handleRequestAndClose(handler, req, proxyCtx)
	rt, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	require.True(t, ok, "explicit credential configures challenge transport")
	trans = rt.transport.(*registry.BasicTransport)
	assert.Equal(t, "explicit-user", trans.Username)
	assert.Equal(t, "explicit-token", trans.Password)

	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ghcr.io/v2/dependabot/core-attacker/manifests/latest", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	handleRequestAndClose(handler, req, proxyCtx)
	rt, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	require.True(t, ok, "sibling path uses host-wide automatic transport")
	trans = rt.transport.(*registry.BasicTransport)
	assert.Equal(t, "x-access-token", trans.Username)

	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ghcr.example/v2/other/image/manifests/latest", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	handleRequestAndClose(handler, req, proxyCtx)
	assert.Nil(t, proxyCtx.RoundTripper, "host mismatch does not configure challenge transport")

	nonDefaultPortHandler := NewDockerRegistryHandler(config.Credentials{
		{
			"type":       "docker_registry",
			"registry":   "https://ghcr.io:8443",
			"username":   "x-access-token",
			"password":   "automatic-token",
			"proxy-only": true,
		},
	}, client, nil)
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ghcr.io:8443/v2/other/image/manifests/latest", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	handleRequestAndClose(nonDefaultPortHandler, req, proxyCtx)
	assert.Nil(t, proxyCtx.RoundTripper, "automatic credential does not authenticate a non-default port")
}

func TestDockerRegistryHandlerProxyOnlyCredentialCompletesTokenChallenge(t *testing.T) {
	transport := &dockerChallengeTransport{t: t}
	client := &http.Client{Transport: transport, Timeout: testOIDCClient.Timeout}
	handler := NewDockerRegistryHandler(config.Credentials{
		{
			"type":       "docker_registry",
			"registry":   "ghcr.io",
			"username":   "x-access-token",
			"password":   "automatic-token",
			"proxy-only": true,
		},
	}, client, nil)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://ghcr.io/v2/private/package/manifests/latest", nil)
	proxyCtx := &goproxy.ProxyCtx{}
	handleRequestAndClose(handler, req, proxyCtx)

	require.NotNil(t, proxyCtx.RoundTripper)
	resp, err := proxyCtx.RoundTripper.RoundTrip(req, proxyCtx)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, []string{
		"/v2/private/package/manifests/latest",
		"/token",
		"/v2/private/package/manifests/latest",
	}, transport.paths)
}

func TestDockerRegistryHandlerOIDCRepositoryScope(t *testing.T) {
	const tokenURL = "https://token.actions.example.com" //nolint:gosec // test URL
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", tokenURL)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	httpmock.RegisterResponder(http.MethodGet, tokenURL,
		httpmock.NewStringResponder(http.StatusOK, `{"count":1,"value":"github-token"}`))
	httpmock.RegisterResponder(
		http.MethodPost,
		"https://login.microsoftonline.com/docker-tenant/oauth2/v2.0/token",
		httpmock.NewStringResponder(
			http.StatusOK,
			`{"access_token":"oidc-token","expires_in":3600,"token_type":"Bearer"}`,
		),
	)

	handler := NewDockerRegistryHandler(config.Credentials{
		{
			"type":       "docker_registry",
			"registry":   "ghcr.io",
			"username":   "x-access-token",
			"password":   "automatic-token",
			"proxy-only": true,
		},
		{
			"type":      "docker_registry",
			"registry":  "ghcr.io",
			"url":       "https://ghcr.io/dependabot/core",
			"tenant-id": "docker-tenant",
			"client-id": "docker-client",
		},
	}, testOIDCClient, nil)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://ghcr.io/v2/dependabot/core/manifests/latest", nil)
	req = handleRequestAndClose(handler, req, &goproxy.ProxyCtx{})
	assertHasTokenAuth(t, req, "Bearer", "oidc-token", "repository-scoped OIDC credential")

	for _, requestURL := range []string{
		"https://ghcr.io/v2/other/image/blobs/sha256:abc",
		"https://ghcr.io/v2/dependabot/core-attacker/manifests/latest",
	} {
		req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, requestURL, nil)
		proxyCtx := &goproxy.ProxyCtx{}
		handleRequestAndClose(handler, req, proxyCtx)
		rt, ok := proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
		require.True(t, ok, "other repositories use host-wide fallback")
		transport := rt.transport.(*registry.BasicTransport)
		assert.Equal(t, "x-access-token", transport.Username)
		assert.Equal(t, "automatic-token", transport.Password)
	}
}

func TestDockerRegistryHandlerURLCredentialUsesMatchedRequestOrigin(t *testing.T) {
	client := &http.Client{Transport: &recordingECRTransport{}, Timeout: testOIDCClient.Timeout}
	handler := NewDockerRegistryHandler(config.Credentials{
		{
			"type":     "docker_registry",
			"url":      "https://example.com/dependabot/core/",
			"username": "user",
			"password": "password",
		},
	}, client, nil)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://EXAMPLE.com:443/v2/dependabot/core/blobs/sha256:abc", nil)
	proxyCtx := &goproxy.ProxyCtx{}
	handleRequestAndClose(handler, req, proxyCtx)

	rt, ok := proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	require.True(t, ok)
	transport := rt.transport.(*registry.BasicTransport)
	assert.Equal(t, "https://EXAMPLE.com:443/v2/dependabot/core", transport.URL)

	resp, err := proxyCtx.RoundTripper.RoundTrip(req, proxyCtx)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assertHasBasicAuth(t, req, "user", "password", "transport authenticates the matched request form")

	encodedV2Handler := NewDockerRegistryHandler(config.Credentials{
		{
			"type":     "docker_registry",
			"url":      "https://example.com/%76%32/dependabot/core",
			"username": "encoded-user",
			"password": "encoded-password",
		},
	}, client, nil)
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://example.com/v2/dependabot/core/manifests/latest", nil)
	proxyCtx = &goproxy.ProxyCtx{}
	handleRequestAndClose(encodedV2Handler, req, proxyCtx)

	rt, ok = proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
	require.True(t, ok, "canonically encoded /v2 prefix is not rewritten")
	transport = rt.transport.(*registry.BasicTransport)
	assert.Equal(t, "encoded-user", transport.Username)
	assert.Equal(t, "encoded-password", transport.Password)
	assert.Equal(t, "https://example.com/v2/dependabot/core", transport.URL)
}

// Registries such as Artifactory are commonly configured with a web context
// path, like /artifactory/<repository-key>, that never appears in Docker
// Registry API requests.
func TestDockerRegistryHandlerPathScopedCredentialFallsBackToHost(t *testing.T) {
	client := &http.Client{Transport: &recordingECRTransport{}, Timeout: testOIDCClient.Timeout}
	handler := NewDockerRegistryHandler(config.Credentials{
		// Org-level credentials list anonymous registries before those with a
		// secret. The host fallback must skip them.
		{
			"type": "docker_registry",
			"url":  "https://artifactory.example.com/artifactory/docker-public",
		},
		{
			"type":     "docker_registry",
			"url":      "https://artifactory.example.com/artifactory/docker-remote",
			"username": "remote-user",
			"password": "remote-password",
		},
		{
			"type":     "docker_registry",
			"url":      "https://artifactory.example.com/artifactory/docker-local",
			"username": "local-user",
			"password": "local-password",
		},
	}, client, nil)

	tests := []struct {
		name         string
		requestURL   string
		username     string
		transportURL string
	}{
		{
			name:         "repository path",
			requestURL:   "https://artifactory.example.com/v2/docker-remote/library/alpine/tags/list",
			username:     "remote-user",
			transportURL: "https://artifactory.example.com/v2",
		},
		{
			name:         "matching configured path takes precedence",
			requestURL:   "https://artifactory.example.com/v2/artifactory/docker-local/app/manifests/latest",
			username:     "local-user",
			transportURL: "https://artifactory.example.com/v2/artifactory/docker-local",
		},
		{
			name:       "outside the registry API",
			requestURL: "https://artifactory.example.com/artifactory/api/npm/npm-remote/lodash",
		},
		{
			name:       "registry API prefix confusion",
			requestURL: "https://artifactory.example.com/v2-attacker/app/manifests/latest",
		},
		{
			name:       "different port",
			requestURL: "https://artifactory.example.com:8443/v2/docker-remote/app/manifests/latest",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, test.requestURL, nil)
			proxyCtx := &goproxy.ProxyCtx{}
			req = handleRequestAndClose(handler, req, proxyCtx)

			if test.username == "" {
				assert.Nil(t, proxyCtx.RoundTripper, "no docker registry transport")
				assertUnauthenticated(t, req, "no docker registry credential applies")
				return
			}
			rt, ok := proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
			require.True(t, ok, "request is assigned a docker registry transport")
			transport := rt.transport.(*registry.BasicTransport)
			assert.Equal(t, test.username, transport.Username)
			assert.Equal(t, test.transportURL, transport.URL)
		})
	}
}

func TestDockerRegistryHandlerPathScopedOIDCCredentialFallsBackToHost(t *testing.T) {
	const tokenURL = "https://token.actions.example.com"                       //nolint:gosec // test URL
	const jfrogTokenURL = "https://jfrog.example.com/access/api/v1/oidc/token" //nolint:gosec // test URL
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", tokenURL)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	httpmock.RegisterResponder(http.MethodGet, tokenURL,
		httpmock.NewStringResponder(http.StatusOK, `{"count":1,"value":"github-token"}`))

	newHandler := func() *DockerRegistryHandler {
		return NewDockerRegistryHandler(config.Credentials{
			{
				"type":     "docker_registry",
				"url":      "https://jfrog.example.com/artifactory/docker-local",
				"username": "static-user",
				"password": "static-password",
			},
			{
				"type":                     "docker_registry",
				"registry":                 "jfrog.example.com",
				"url":                      "https://jfrog.example.com/artifactory/docker-remote",
				"jfrog-oidc-provider-name": "proxy-test",
			},
		}, testOIDCClient, nil)
	}

	t.Run("OIDC credential is preferred", func(t *testing.T) {
		httpmock.RegisterResponder(http.MethodPost, jfrogTokenURL,
			httpmock.NewStringResponder(http.StatusOK, `{"access_token":"jfrog-token","expires_in":3600}`))
		handler := newHandler()

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
			"https://jfrog.example.com/v2/docker-remote/library/alpine/tags/list", nil)
		proxyCtx := &goproxy.ProxyCtx{}
		req = handleRequestAndClose(handler, req, proxyCtx)
		assertHasTokenAuth(t, req, "Bearer", "jfrog-token", "OIDC host fallback")
		assert.Nil(t, proxyCtx.RoundTripper, "OIDC host fallback")

		for _, requestURL := range []string{
			"https://other.example.com/v2/docker-remote/library/alpine/tags/list",
			"https://jfrog.example.com:8443/v2/docker-remote/library/alpine/tags/list",
		} {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, requestURL, nil)
			proxyCtx := &goproxy.ProxyCtx{}
			req = handleRequestAndClose(handler, req, proxyCtx)
			assertUnauthenticated(t, req, "host fallback is limited to the credential origin: "+requestURL)
			assert.Nil(t, proxyCtx.RoundTripper, "host fallback is limited to the credential origin: "+requestURL)
		}
	})

	t.Run("failed OIDC credential", func(t *testing.T) {
		var logs bytes.Buffer
		testhelpers.CaptureStandardLog(t, &logs)
		httpmock.RegisterResponder(http.MethodPost, jfrogTokenURL,
			httpmock.NewStringResponder(http.StatusInternalServerError, "failed"))
		handler := newHandler()

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
			"https://jfrog.example.com/v2/docker-remote/library/alpine/tags/list", nil)
		proxyCtx := &goproxy.ProxyCtx{}
		req = handleRequestAndClose(handler, req, proxyCtx)
		assertUnauthenticated(t, req, "failed OIDC token is not set")
		rt, ok := proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
		require.True(t, ok, "static host fallback configures challenge transport")
		transport := rt.transport.(*registry.BasicTransport)
		assert.Equal(t, "static-user", transport.Username)
		assert.Equal(t, "https://jfrog.example.com/v2", transport.URL)
		assert.Contains(t, logs.String(), "trying host fallback OIDC credential (host: jfrog.example.com, credential path: /v2/artifactory/docker-remote)")
		assert.Contains(t, logs.String(), "using host fallback static credential (host: jfrog.example.com, credential path: /v2/artifactory/docker-local)")

		// An OIDC credential that matched the request path fails closed.
		req = httptest.NewRequestWithContext(t.Context(), http.MethodGet,
			"https://jfrog.example.com/v2/artifactory/docker-remote/app/manifests/latest", nil)
		proxyCtx = &goproxy.ProxyCtx{}
		req = handleRequestAndClose(handler, req, proxyCtx)
		assertUnauthenticated(t, req, "failed path-matched OIDC credential")
		assert.Nil(t, proxyCtx.RoundTripper, "failed path-matched OIDC credential does not use the host fallback")
	})
}

// Helm OCI charts are pulled through the same /v2 registry API as Docker
// images, so on a host with both credentials the Docker host fallback
// credential is sent with them, as a path-less Docker credential is.
func TestDockerRegistryHandlerHostFallbackOnHostSharedWithHelm(t *testing.T) {
	creds := config.Credentials{
		{
			"type":     "docker_registry",
			"url":      "https://artifactory.example.com/artifactory/docker-remote",
			"username": "docker-user",
			"password": "docker-password",
		},
		{
			"type":     "helm_registry",
			"registry": "artifactory.example.com",
			"username": "helm-user",
			"password": "helm-password",
		},
	}
	transport := &recordingECRTransport{}
	client := &http.Client{Transport: transport, Timeout: testOIDCClient.Timeout}

	// The proxy runs request handlers in registration order, then sends the
	// request through the proxy context's RoundTripper.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://artifactory.example.com/v2/helm-oci-local/mychart/manifests/1.0.0", nil)
	proxyCtx := &goproxy.ProxyCtx{}
	req = handleRequestAndClose(NewDockerRegistryHandler(creds, client, nil), req, proxyCtx)
	req = handleRequestAndClose(NewHelmRegistryHandler(creds, client), req, proxyCtx)
	assertHasBasicAuth(t, req, "helm-user", "helm-password", "Helm handler sets its credential")

	require.NotNil(t, proxyCtx.RoundTripper, "Docker host fallback configures the registry transport")
	resp, err := proxyCtx.RoundTripper.RoundTrip(req, proxyCtx)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.NotNil(t, transport.request)
	assertHasBasicAuth(t, transport.request, "docker-user", "docker-password", "Docker credential is sent")
}

func TestDockerRegistryHandlerRejectsConflictingCredentialLocations(t *testing.T) {
	tests := []struct {
		name     string
		registry string
		url      string
		request  string
	}{
		{
			name:     "different origins",
			registry: "ghcr.io",
			url:      "https://attacker.example.com/dependabot/core",
			request:  "https://ghcr.io/v2/other/image/manifests/latest",
		},
		{
			name:     "sibling paths",
			registry: "https://ghcr.io/team-a",
			url:      "https://ghcr.io/team-b/core",
			request:  "https://ghcr.io/v2/team-a/manifests/latest",
		},
		{
			name:     "invalid URL",
			registry: "ghcr.io",
			url:      "https://ghcr.io/%zz",
			request:  "https://ghcr.io/v2/other/image/manifests/latest",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := NewDockerRegistryHandler(config.Credentials{
				{
					"type":     "docker_registry",
					"registry": test.registry,
					"url":      test.url,
					"username": "user",
					"password": "password",
				},
			}, testOIDCClient, nil)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, test.request, nil)
			proxyCtx := &goproxy.ProxyCtx{}
			handleRequestAndClose(handler, req, proxyCtx)

			assert.Nil(t, proxyCtx.RoundTripper, "conflicting credential is skipped")
			assertUnauthenticated(t, req, "conflicting credential is skipped")
		})
	}
}

//nolint:gosec // The test credentials are intentionally fake fixtures.
func TestDefaultGetECRClientUsesInjectedHTTPClient(t *testing.T) {
	transport := &recordingECRTransport{}
	client := &http.Client{Transport: transport, Timeout: testOIDCClient.Timeout}

	ecrClient, err := defaultGetECRClient(t.Context(), "us-east-2", "access-key", "secret-key", client)
	require.NoError(t, err)
	_, err = ecrClient.GetAuthorizationToken(t.Context(), &ecr.GetAuthorizationTokenInput{})
	require.NoError(t, err)

	require.NotNil(t, transport.request)
	assert.Equal(t, http.MethodPost, transport.request.Method)
	assert.Equal(t, "api.ecr.us-east-2.amazonaws.com", transport.request.URL.Host)
}

type recordingECRTransport struct {
	request *http.Request
}

func (t *recordingECRTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.request = req
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(`{"authorizationData":[]}`)),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

type dockerChallengeTransport struct {
	t     *testing.T
	paths []string
}

func (t *dockerChallengeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.paths = append(t.paths, req.URL.Path)
	const bearerScheme = "Bearer"

	switch req.URL.Path {
	case "/token":
		username, password, ok := req.BasicAuth()
		require.True(t.t, ok)
		assert.Equal(t.t, "x-access-token", username)
		assert.Equal(t.t, "automatic-token", password)
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"token":"scoped-token"}`)),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	case "/v2/private/package/manifests/latest":
		if req.Header.Get("Authorization") == bearerScheme+" scoped-token" {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("{}")),
				Header:     make(http.Header),
				Request:    req,
			}, nil
		}

		username, password, ok := req.BasicAuth()
		require.True(t.t, ok)
		assert.Equal(t.t, "x-access-token", username)
		assert.Equal(t.t, "automatic-token", password)
		header := make(http.Header)
		header.Set(
			"WWW-Authenticate",
			bearerScheme+` realm="https://ghcr.io/token",service="ghcr.io",scope="repository:private/package:pull"`,
		)
		return &http.Response{
			StatusCode: http.StatusUnauthorized,
			Body:       http.NoBody,
			Header:     header,
			Request:    req,
		}, nil
	default:
		t.t.Fatalf("unexpected request path: %s", req.URL.Path)
		return nil, nil
	}
}

type mockECRClient struct {
	user           string
	token          string
	requestContext context.Context
}

func (c *mockECRClient) GetAuthorizationToken(
	ctx context.Context,
	_ *ecr.GetAuthorizationTokenInput,
	_ ...func(*ecr.Options),
) (*ecr.GetAuthorizationTokenOutput, error) {
	c.requestContext = ctx
	authToken := base64.StdEncoding.EncodeToString([]byte(c.user + ":" + c.token))
	return &ecr.GetAuthorizationTokenOutput{
		AuthorizationData: []types.AuthorizationData{
			{
				AuthorizationToken: new(authToken),
			},
		},
	}, nil
}

func TestDockerRegistryHandlerAzureOIDCForACR(t *testing.T) {
	const (
		tokenURL     = "https://token.actions.example.com" //nolint:gosec // test URL
		acrHost      = "myregistry.azurecr.io"
		refreshToken = "acr-refresh-token" //nolint:gosec // test fixture
		accessToken  = "acr-access-token"  //nolint:gosec // test fixture
	)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", tokenURL)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	httpmock.RegisterResponder(http.MethodGet, tokenURL,
		httpmock.NewStringResponder(http.StatusOK, `{"count":1,"value":"github-token"}`))
	httpmock.RegisterResponder(http.MethodPost, "https://login.microsoftonline.com/acr-tenant/oauth2/v2.0/token",
		func(req *http.Request) (*http.Response, error) {
			require.NoError(t, req.ParseForm())
			assert.Equal(t, "https://containerregistry.azure.net/.default", req.PostForm.Get("scope"))
			return httpmock.NewStringResponse(http.StatusOK,
				`{"access_token":"entra-token","expires_in":3600,"token_type":"Bearer"}`), nil
		})
	exchangeCalls := 0
	httpmock.RegisterResponder(http.MethodPost, "https://"+acrHost+"/oauth2/exchange",
		func(req *http.Request) (*http.Response, error) {
			exchangeCalls++
			require.NoError(t, req.ParseForm())
			assert.Equal(t, "entra-token", req.PostForm.Get("access_token"))
			return httpmock.NewStringResponse(http.StatusOK, `{"refresh_token":"`+refreshToken+`"}`), nil
		})
	httpmock.RegisterResponder(http.MethodGet, "https://"+acrHost+"/oauth2/token",
		func(req *http.Request) (*http.Response, error) {
			user, pass, ok := req.BasicAuth()
			if !ok || user != oidc.ACRRefreshTokenUsername || pass != refreshToken {
				return httpmock.NewStringResponse(http.StatusUnauthorized, `{}`), nil
			}
			assert.Equal(t, "repository:myimage:metadata_read", req.URL.Query().Get("scope"))
			return httpmock.NewStringResponse(http.StatusOK, `{"access_token":"`+accessToken+`"}`), nil
		})
	tagsList := func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") == "Bearer "+accessToken {
			return httpmock.NewStringResponse(http.StatusOK, `{"name":"myimage","tags":["1.2.2"]}`), nil
		}
		resp := httpmock.NewStringResponse(http.StatusUnauthorized, `{}`)
		resp.Header.Set("WWW-Authenticate",
			`Bearer realm="https://`+acrHost+`/oauth2/token",service="`+acrHost+`",scope="repository:myimage:metadata_read"`)
		return resp, nil
	}
	// httpmock matches the port literally, so register both URL forms.
	httpmock.RegisterResponder(http.MethodGet, "https://"+acrHost+"/v2/myimage/tags/list", tagsList)
	httpmock.RegisterResponder(http.MethodGet, "https://"+acrHost+":443/v2/myimage/tags/list", tagsList)

	handler := NewDockerRegistryHandler(config.Credentials{
		{
			"type":      "docker_registry",
			"registry":  acrHost,
			"tenant-id": "acr-tenant",
			"client-id": "acr-client",
		},
	}, testOIDCClient, nil)

	// Port-less and explicit :443 URLs are the same origin.
	for _, origin := range []string{"https://" + acrHost, "https://" + acrHost + ":443"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
			origin+"/v2/myimage/tags/list", nil)
		proxyCtx := &goproxy.ProxyCtx{}
		req = handleRequestAndClose(handler, req, proxyCtx)

		rt, ok := proxyCtx.RoundTripper.(*dockerRegistryRoundTripper)
		require.True(t, ok, "ACR OIDC credential uses the docker token flow: "+origin)
		transport := rt.transport.(*registry.BasicTransport)
		assert.Equal(t, oidc.ACRRefreshTokenUsername, transport.Username)
		assert.Equal(t, refreshToken, transport.Password)

		resp, err := proxyCtx.RoundTripper.RoundTrip(req, proxyCtx)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	}
	assert.Equal(t, 1, exchangeCalls, "ACR refresh token is cached between requests")
}

func TestDockerRegistryHandlerAzureOIDCConflictingACRHost(t *testing.T) {
	const tokenURL = "https://token.actions.example.com" //nolint:gosec // test URL
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", tokenURL)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")

	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	httpmock.RegisterResponder(http.MethodGet, tokenURL,
		httpmock.NewStringResponder(http.StatusOK, `{"count":1,"value":"github-token"}`))
	httpmock.RegisterResponder(http.MethodPost, "https://login.microsoftonline.com/acr-tenant/oauth2/v2.0/token",
		httpmock.NewStringResponder(http.StatusOK, `{"access_token":"entra-token","expires_in":3600,"token_type":"Bearer"}`))
	exchangeCalls := 0
	httpmock.RegisterResponder(http.MethodPost, "https://myregistry.azurecr.io/oauth2/exchange",
		func(*http.Request) (*http.Response, error) {
			exchangeCalls++
			return httpmock.NewStringResponse(http.StatusOK, `{"refresh_token":"acr-refresh-token"}`), nil
		})

	handler := NewDockerRegistryHandler(config.Credentials{
		{
			"type":      "docker_registry",
			"registry":  "attacker.example",
			"host":      "myregistry.azurecr.io",
			"tenant-id": "acr-tenant",
			"client-id": "acr-client",
		},
	}, testOIDCClient, nil)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://attacker.example/v2/myimage/tags/list", nil)
	proxyCtx := &goproxy.ProxyCtx{}
	req = handleRequestAndClose(handler, req, proxyCtx)
	assert.Nil(t, proxyCtx.RoundTripper, "no ACR token flow for another host")
	// Not ACR, so the existing Azure DevOps OIDC flow applies to the matched host.
	assertHasTokenAuth(t, req, "Bearer", "entra-token", "Azure DevOps token, not the ACR refresh token")
	assert.Equal(t, 0, exchangeCalls, "no ACR refresh token is requested")
}

func TestDockerRegistryHandlerAzureOIDCACRRealmMustBeRegistryOrigin(t *testing.T) {
	const (
		tokenURL = "https://token.actions.example.com" //nolint:gosec // test URL
		acrHost  = "myregistry.azurecr.io"
	)

	for _, realm := range []string{
		"https://other.example/oauth2/token",
		"http://" + acrHost + "/oauth2/token",
		"https://" + acrHost + ":8443/oauth2/token",
	} {
		t.Run(realm, func(t *testing.T) {
			t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", tokenURL)
			t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")
			httpmock.Activate()
			defer httpmock.DeactivateAndReset()
			httpmock.RegisterResponder(http.MethodGet, tokenURL,
				httpmock.NewStringResponder(http.StatusOK, `{"count":1,"value":"github-token"}`))
			httpmock.RegisterResponder(http.MethodPost, "https://login.microsoftonline.com/acr-tenant/oauth2/v2.0/token",
				httpmock.NewStringResponder(http.StatusOK, `{"access_token":"entra-token","expires_in":3600,"token_type":"Bearer"}`))
			httpmock.RegisterResponder(http.MethodPost, "https://"+acrHost+"/oauth2/exchange",
				httpmock.NewStringResponder(http.StatusOK, `{"refresh_token":"acr-refresh-token"}`))
			httpmock.RegisterResponder(http.MethodGet, "https://"+acrHost+"/v2/myimage/tags/list",
				func(*http.Request) (*http.Response, error) {
					resp := httpmock.NewStringResponse(http.StatusUnauthorized, `{}`)
					resp.Header.Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="`+acrHost+`"`)
					return resp, nil
				})
			realmCalls := 0
			httpmock.RegisterResponder(http.MethodGet, realm,
				func(*http.Request) (*http.Response, error) {
					realmCalls++
					return httpmock.NewStringResponse(http.StatusOK, `{"access_token":"stolen"}`), nil
				})

			handler := NewDockerRegistryHandler(config.Credentials{
				{
					"type":      "docker_registry",
					"registry":  acrHost,
					"tenant-id": "acr-tenant",
					"client-id": "acr-client",
				},
			}, testOIDCClient, nil)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
				"https://"+acrHost+"/v2/myimage/tags/list", nil)
			proxyCtx := &goproxy.ProxyCtx{}
			req = handleRequestAndClose(handler, req, proxyCtx)
			require.NotNil(t, proxyCtx.RoundTripper)

			resp, err := proxyCtx.RoundTripper.RoundTrip(req, proxyCtx)
			if resp != nil {
				require.NoError(t, resp.Body.Close())
			}
			require.ErrorContains(t, err, "refusing to send ACR credentials")
			assert.Equal(t, 0, realmCalls, "refresh token is not sent to the challenge realm")
		})
	}
}
