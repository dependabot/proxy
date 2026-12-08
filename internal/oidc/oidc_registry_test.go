package oidc

import (
	"bytes"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/jarcoal/httpmock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dependabot/proxy/internal/config"
	"github.com/dependabot/proxy/internal/testhelpers"
)

func setupOIDCEnv(t *testing.T) {
	t.Helper()
	t.Setenv(envActionsIDTokenRequestURL, "https://token.actions.example.com")
	t.Setenv(envActionsIDTokenRequestToken, "sometoken")
}

func mockAzureOIDC(t *testing.T, tenantID, token string) {
	t.Helper()
	httpmock.RegisterResponder("GET", "https://token.actions.example.com",
		httpmock.NewStringResponder(200, `{"count": 1, "value": "sometoken"}`))
	httpmock.RegisterResponder("POST",
		"https://login.microsoftonline.com/"+tenantID+"/oauth2/v2.0/token",
		httpmock.NewStringResponder(200, `{
			"access_token": "`+token+`",
			"expires_in": 3600,
			"token_type": "Bearer"
		}`))
}

func azureCred(tenantID, clientID string) config.Credential {
	return config.Credential{
		"type":      "test_registry",
		"tenant-id": tenantID,
		"client-id": clientID,
	}
}

func azureCredWithURL(tenantID, clientID, url string) config.Credential {
	cred := azureCred(tenantID, clientID)
	cred["url"] = url
	return cred
}

func azureCredWithRegistry(tenantID, clientID, registry string) config.Credential {
	cred := azureCred(tenantID, clientID)
	cred["registry"] = registry
	return cred
}

func TestOIDCRegistry_Register_SingleCredential(t *testing.T) {
	setupOIDCEnv(t)
	r := NewOIDCRegistry(testHTTPClient)

	cred := azureCredWithURL("tenant-1", "client-1", "https://registry.example.com/packages")
	oidcCred, key, ok := r.Register(cred, []string{"url"}, "test registry")

	assert.True(t, ok, "should register successfully")
	assert.NotNil(t, oidcCred)
	assert.Equal(t, "https://registry.example.com/packages", key)
}

func TestOIDCRegistry_Register_URLFieldPriority(t *testing.T) {
	setupOIDCEnv(t)
	r := NewOIDCRegistry(testHTTPClient)

	cred := config.Credential{
		"type":      "test_registry",
		"tenant-id": "tenant-1",
		"client-id": "client-1",
		"registry":  "https://registry.example.com/from-registry",
		"url":       "https://registry.example.com/from-url",
	}

	_, key, ok := r.Register(cred, []string{"registry", "url"}, "test registry")

	assert.True(t, ok, "should register successfully")
	assert.Equal(t, "https://registry.example.com/from-registry", key, "should prefer first urlField")
}

func TestOIDCRegistry_Register_FallsBackToHost(t *testing.T) {
	setupOIDCEnv(t)
	r := NewOIDCRegistry(testHTTPClient)

	cred := config.Credential{
		"type":      "test_registry",
		"tenant-id": "tenant-1",
		"client-id": "client-1",
		"host":      "registry.example.com",
	}

	_, key, ok := r.Register(cred, []string{"url"}, "test registry")

	assert.True(t, ok, "should register with host fallback")
	assert.Equal(t, "registry.example.com", key)
}

func TestOIDCRegistry_Register_NotOIDC(t *testing.T) {
	// Ensure OIDC env vars are not set — CreateOIDCCredential will return nil
	t.Setenv(envActionsIDTokenRequestURL, "")
	t.Setenv(envActionsIDTokenRequestToken, "")

	r := NewOIDCRegistry(testHTTPClient)
	cred := config.Credential{
		"type": "test_registry",
		"url":  "https://registry.example.com",
	}

	oidcCred, key, ok := r.Register(cred, []string{"url"}, "test registry")

	assert.False(t, ok)
	assert.Nil(t, oidcCred)
	assert.Empty(t, key)
}

func TestOIDCRegistry_Register_NoKeyAvailable(t *testing.T) {
	setupOIDCEnv(t)
	r := NewOIDCRegistry(testHTTPClient)

	// Credential with OIDC params but no URL or host
	cred := config.Credential{
		"type":      "test_registry",
		"tenant-id": "tenant-1",
		"client-id": "client-1",
	}

	oidcCred, key, ok := r.Register(cred, []string{"url"}, "test registry")

	assert.False(t, ok, "should not register without a key")
	assert.NotNil(t, oidcCred, "credential was created but couldn't be stored")
	assert.Empty(t, key)
}

func TestOIDCRegistry_TryAuth_SingleCredential(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockAzureOIDC(t, "tenant-1", "__test_token__")

	r := NewOIDCRegistry(testHTTPClient)
	cred := azureCredWithURL("tenant-1", "client-1", "https://registry.example.com/packages")
	r.Register(cred, []string{"url"}, "test registry")

	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://registry.example.com/packages/some-package", nil)
	ok := r.TryAuth(req, nil)

	assert.True(t, ok, "should authenticate")
	assert.Equal(t, "Bearer __test_token__", req.Header.Get("Authorization"))
}

func TestOIDCRegistry_TryAuth_SameHostDifferentPaths_NoCollision(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()

	mockAzureOIDC(t, "tenant-A", "token-feed-A")
	mockAzureOIDC(t, "tenant-B", "token-feed-B")

	r := NewOIDCRegistry(testHTTPClient)

	// Two registries on the same host with different paths
	credA := azureCredWithURL("tenant-A", "client-A",
		"https://pkgs.dev.azure.com/org/_packaging/feed-A/npm/registry/")
	credB := azureCredWithURL("tenant-B", "client-B",
		"https://pkgs.dev.azure.com/org/_packaging/feed-B/npm/registry/")

	_, keyA, okA := r.Register(credA, []string{"url"}, "test registry")
	_, keyB, okB := r.Register(credB, []string{"url"}, "test registry")

	require.True(t, okA, "feed-A should register")
	require.True(t, okB, "feed-B should register")
	assert.NotEqual(t, keyA, keyB, "keys should be different")

	// Request to feed-A should get feed-A's token
	reqA := httptest.NewRequestWithContext(t.Context(), "GET",
		"https://pkgs.dev.azure.com/org/_packaging/feed-A/npm/registry/@scope/package", nil)
	ok := r.TryAuth(reqA, nil)
	assert.True(t, ok, "feed-A request should be authenticated")
	assert.Equal(t, "Bearer token-feed-A", reqA.Header.Get("Authorization"),
		"feed-A request should get feed-A's token")

	// Request to feed-B should get feed-B's token
	reqB := httptest.NewRequestWithContext(t.Context(), "GET",
		"https://pkgs.dev.azure.com/org/_packaging/feed-B/npm/registry/@scope/package", nil)
	ok = r.TryAuth(reqB, nil)
	assert.True(t, ok, "feed-B request should be authenticated")
	assert.Equal(t, "Bearer token-feed-B", reqB.Header.Get("Authorization"),
		"feed-B request should get feed-B's token")
}

func TestOIDCRegistry_TryAuth_HostOnlyMatchesAnyPath(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockAzureOIDC(t, "tenant-1", "__test_token__")

	r := NewOIDCRegistry(testHTTPClient)

	// Register with host only (no path)
	cred := config.Credential{
		"type":      "test_registry",
		"tenant-id": "tenant-1",
		"client-id": "client-1",
		"host":      "registry.example.com",
	}
	r.Register(cred, []string{"url"}, "test registry")

	// Should match any path on that host
	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://registry.example.com/any/path/here", nil)
	ok := r.TryAuth(req, nil)

	assert.True(t, ok, "host-only credential should match any path")
	assert.Equal(t, "Bearer __test_token__", req.Header.Get("Authorization"))
}

func TestOIDCRegistry_TryAuth_NoMatch(t *testing.T) {
	setupOIDCEnv(t)
	r := NewOIDCRegistry(testHTTPClient)

	cred := azureCredWithURL("tenant-1", "client-1", "https://registry.example.com/packages")
	r.Register(cred, []string{"url"}, "test registry")

	// Request to a different host
	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://other.example.com/packages/something", nil)
	ok := r.TryAuth(req, nil)

	assert.False(t, ok, "should not match different host")
	assert.Empty(t, req.Header.Get("Authorization"))
}

func TestOIDCRegistry_TryAuth_WrongPathNoMatch(t *testing.T) {
	setupOIDCEnv(t)
	r := NewOIDCRegistry(testHTTPClient)

	cred := azureCredWithURL("tenant-1", "client-1",
		"https://pkgs.dev.azure.com/org/_packaging/feed-A/npm/registry/")
	r.Register(cred, []string{"url"}, "test registry")

	// Request to same host but different feed path
	req := httptest.NewRequestWithContext(t.Context(), "GET",
		"https://pkgs.dev.azure.com/org/_packaging/feed-B/npm/registry/@scope/pkg", nil)
	ok := r.TryAuth(req, nil)

	assert.False(t, ok, "should not match different path")
	assert.Empty(t, req.Header.Get("Authorization"))
}

func TestOIDCRegistry_CredentialForRequestConcurrentRegistration(t *testing.T) {
	r := NewOIDCRegistry(testHTTPClient)
	credential := &OIDCCredential{
		parameters: &AzureOIDCParameters{
			TenantID: "tenant-1",
			ClientID: "client-1",
		},
	}
	r.RegisterURL("https://registry.example.com/packages", credential, "test registry")

	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://registry.example.com/packages/some-package", nil)

	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			r.RegisterURL(
				"https://registry.example.com/packages/feed-"+strconv.Itoa(i),
				credential,
				"test registry",
			)
		}(i)
		go func() {
			defer wg.Done()
			for range 100 {
				_ = r.CredentialForRequest(req)
			}
		}()
	}
	wg.Wait()

	assert.Same(t, credential, r.CredentialForRequest(req))
}

func TestOIDCRegistry_CredentialForRequestRequiresPathBoundary(t *testing.T) {
	r := NewOIDCRegistry(testHTTPClient)
	credential := &OIDCCredential{
		parameters: &AzureOIDCParameters{
			TenantID: "tenant-1",
			ClientID: "client-1",
		},
	}
	r.RegisterURL("https://registry.example.com/dependabot", credential, "test registry")

	tests := []struct {
		name string
		url  string
		want bool
	}{
		{name: "exact path", url: "https://registry.example.com/dependabot", want: true},
		{name: "ordinary child", url: "https://registry.example.com/dependabot/package", want: true},
		{name: "encoded package child", url: "https://registry.example.com/dependabot/@scope%2Fpackage", want: true},
		{name: "sibling path", url: "https://registry.example.com/dependabot-attacker/package"},
		{name: "encoded separator", url: "https://registry.example.com/dependabot%2Fattacker/package"},
		{name: "encoded separator introducing parent component", url: "https://registry.example.com/dependabot/%2e%2e%2fattacker"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), "GET", test.url, nil)
			if test.want {
				assert.Same(t, credential, r.CredentialForRequest(req))
			} else {
				assert.Nil(t, r.CredentialForRequest(req))
			}
		})
	}

	encodedCredential := &OIDCCredential{
		parameters: &AzureOIDCParameters{
			TenantID: "tenant-encoded",
			ClientID: "client-encoded",
		},
	}
	r.RegisterURL("https://registry.example.com/npm/@scope%2Fpackage", encodedCredential, "test registry")
	req := httptest.NewRequestWithContext(t.Context(), "GET",
		"https://registry.example.com/npm/@scope%2fpackage/-/package.tgz", nil,
	)
	assert.Same(t, encodedCredential, r.CredentialForRequest(req))
}

func TestOIDCRegistry_CredentialForRequestUsesCanonicalPathSpecificity(t *testing.T) {
	r := NewOIDCRegistry(testHTTPClient)
	broadCredential := &OIDCCredential{
		parameters: &AzureOIDCParameters{
			TenantID: "tenant-broad",
			ClientID: "client-broad",
		},
	}
	narrowCredential := &OIDCCredential{
		parameters: &AzureOIDCParameters{
			TenantID: "tenant-narrow",
			ClientID: "client-narrow",
		},
	}
	r.RegisterURL("https://registry.example.com/%66%6f%6f", broadCredential, "test registry")
	r.RegisterURL("https://registry.example.com/foo/b", narrowCredential, "test registry")

	req := httptest.NewRequestWithContext(
		t.Context(),
		"GET",
		"https://registry.example.com/foo/b/package",
		nil,
	)

	assert.Same(t, narrowCredential, r.CredentialForRequest(req))
}

func TestOIDCRegistry_RegisterURL(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockAzureOIDC(t, "tenant-1", "__test_token__")

	r := NewOIDCRegistry(testHTTPClient)

	// Register primary URL
	cred := azureCredWithURL("tenant-1", "client-1", "https://nuget.example.com/v3/index.json")
	oidcCred, _, ok := r.Register(cred, []string{"url"}, "nuget feed")
	require.True(t, ok)

	// Register discovered URL (like nuget does)
	r.RegisterURL("https://nuget.example.com/v3/package-content", oidcCred, "nuget resource")

	// Request to discovered URL should be authenticated
	req := httptest.NewRequestWithContext(t.Context(), "GET",
		"https://nuget.example.com/v3/package-content/some-package/1.0.0", nil)
	ok = r.TryAuth(req, nil)

	assert.True(t, ok, "discovered URL should be authenticated")
	assert.Equal(t, "Bearer __test_token__", req.Header.Get("Authorization"))
}

func TestOIDCRegistry_TryAuth_PortMismatch(t *testing.T) {
	setupOIDCEnv(t)
	r := NewOIDCRegistry(testHTTPClient)

	cred := azureCredWithURL("tenant-1", "client-1", "https://registry.example.com:8443/packages")
	r.Register(cred, []string{"url"}, "test registry")

	// Request on default port (443) should not match cred on port 8443
	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://registry.example.com/packages/something", nil)
	ok := r.TryAuth(req, nil)

	assert.False(t, ok, "should not match different port")
}

func TestOIDCRegistry_Register_RegistryField(t *testing.T) {
	setupOIDCEnv(t)
	r := NewOIDCRegistry(testHTTPClient)

	cred := azureCredWithRegistry("tenant-1", "client-1", "ghcr.io")
	_, key, ok := r.Register(cred, []string{"registry"}, "docker registry")

	assert.True(t, ok)
	assert.Equal(t, "ghcr.io", key)
}

func TestOIDCRegistry_TryAuth_PathSpecificBeatsHostOnly(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockAzureOIDC(t, "tenant-1", "__host_only_token__")
	mockAzureOIDC(t, "tenant-2", "__path_specific_token__")

	r := NewOIDCRegistry(testHTTPClient)

	hostOnlyCred := config.Credential{
		"type":      "test_registry",
		"tenant-id": "tenant-1",
		"client-id": "client-1",
		"host":      "registry.example.com",
	}
	pathSpecificCred := azureCredWithURL("tenant-2", "client-2", "https://registry.example.com/packages/private")

	// Register the less specific match first to verify the most specific wins
	r.Register(hostOnlyCred, []string{"url"}, "test registry")
	r.Register(pathSpecificCred, []string{"url"}, "test registry")

	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://registry.example.com/packages/private/module.tgz", nil)
	ok := r.TryAuth(req, nil)

	assert.True(t, ok, "path-specific credential should match request")
	assert.Equal(t, "Bearer __path_specific_token__", req.Header.Get("Authorization"))
}

func TestOIDCRegistry_TryAuth_LongestPathPrefixWins(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockAzureOIDC(t, "tenant-1", "__short_prefix_token__")
	mockAzureOIDC(t, "tenant-2", "__long_prefix_token__")

	r := NewOIDCRegistry(testHTTPClient)

	shortPrefixCred := azureCredWithURL("tenant-1", "client-1", "https://registry.example.com/packages")
	longPrefixCred := azureCredWithURL("tenant-2", "client-2", "https://registry.example.com/packages/private")

	// Register the shorter prefix first to verify specificity over insertion order
	r.Register(shortPrefixCred, []string{"url"}, "test registry")
	r.Register(longPrefixCred, []string{"url"}, "test registry")

	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://registry.example.com/packages/private/module.tgz", nil)
	ok := r.TryAuth(req, nil)

	assert.True(t, ok, "longer path prefix should match request")
	assert.Equal(t, "Bearer __long_prefix_token__", req.Header.Get("Authorization"))
}

func TestOIDCRegistry_TryAuth_CaseInsensitiveHost(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockAzureOIDC(t, "tenant-1", "__test_token__")

	r := NewOIDCRegistry(testHTTPClient)

	cred := azureCredWithURL("tenant-1", "client-1", "https://Registry.Example.COM:443/packages")
	r.Register(cred, []string{"url"}, "test registry")

	// Request with different casing and an omitted default port should still match
	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://REGISTRY.EXAMPLE.COM/packages/something", nil)
	ok := r.TryAuth(req, nil)

	assert.True(t, ok, "host matching should be case-insensitive")
	assert.Equal(t, "Bearer __test_token__", req.Header.Get("Authorization"))
}

func mockCloudsmithOIDC(t *testing.T, namespace, token string) {
	t.Helper()
	httpmock.RegisterResponder("GET", "https://token.actions.example.com",
		httpmock.NewStringResponder(200, `{"count": 1, "value": "sometoken"}`))
	httpmock.RegisterResponder("POST",
		"https://api.cloudsmith.io/openid/"+namespace+"/",
		httpmock.NewStringResponder(200, `{"token": "`+token+`"}`))
}

func cloudsmithCred(namespace, serviceSlug, audience, url string) config.Credential {
	return config.Credential{
		"type":         "test_registry",
		"namespace":    namespace,
		"service-slug": serviceSlug,
		"audience":     audience,
		"url":          url,
	}
}

func TestOIDCRegistry_TryAuth_Cloudsmith_UsesAPIKey(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockCloudsmithOIDC(t, "my-org", "__cs_token__")

	r := NewOIDCRegistry(testHTTPClient)

	cred := cloudsmithCred("my-org", "my-service", "https://cloudsmith.io", "https://dl.cloudsmith.io/basic/my-org/my-repo")
	r.Register(cred, []string{"url"}, "test registry")

	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://dl.cloudsmith.io/basic/my-org/my-repo/some-package", nil)
	ok := r.TryAuth(req, nil)

	assert.True(t, ok, "cloudsmith OIDC should authenticate")
	assert.Equal(t, "__cs_token__", req.Header.Get("X-Api-Key"), "cloudsmith should use X-Api-Key")
	assert.Empty(t, req.Header.Get("Authorization"), "cloudsmith should not set Authorization")
}

func mockGCPOIDC(t *testing.T, token string) {
	t.Helper()
	httpmock.RegisterResponder("GET", "https://token.actions.example.com",
		httpmock.NewStringResponder(200, `{"count": 1, "value": "sometoken"}`))
	httpmock.RegisterResponder("POST", "https://sts.googleapis.com/v1/token",
		httpmock.NewStringResponder(200, `{"access_token": "`+token+`", "expires_in": 3600, "token_type": "urn:ietf:params:oauth:token-type:access_token"}`))
}

func gcpCred(wip, url string) config.Credential {
	return config.Credential{
		"type":                       "test_registry",
		"workload-identity-provider": wip,
		"url":                        url,
	}
}

func TestOIDCRegistry_TryAuth_GCP_UsesBearer(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockGCPOIDC(t, "__gcp_token__")

	r := NewOIDCRegistry(testHTTPClient)

	cred := gcpCred("projects/123/locations/global/workloadIdentityPools/pool/providers/prov", "https://us-central1-python.pkg.dev/my-project/my-repo/simple")
	r.Register(cred, []string{"url"}, "test registry")

	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://us-central1-python.pkg.dev/my-project/my-repo/simple/some-package", nil)
	ok := r.TryAuth(req, nil)

	assert.True(t, ok, "GCP OIDC should authenticate")
	assert.Equal(t, "Bearer __gcp_token__", req.Header.Get("Authorization"), "GCP non-docker should use Bearer")
	assert.Empty(t, req.Header.Get("X-Api-Key"), "GCP should not set X-Api-Key")
}

func TestOIDCRegistry_TryAuth_GCP_DockerUsesBasicAuth(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockGCPOIDC(t, "__gcp_token__")

	r := NewOIDCRegistry(testHTTPClient)

	cred := gcpCred("projects/123/locations/global/workloadIdentityPools/pool/providers/prov", "https://us-central1-docker.pkg.dev/v2/my-project/my-repo")
	r.Register(cred, []string{"url"}, "docker registry")

	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://us-central1-docker.pkg.dev/v2/my-project/my-repo/manifests/latest", nil)
	ok := r.TryAuth(req, nil)

	assert.True(t, ok, "GCP OIDC should authenticate docker")
	// Basic auth: oauth2accesstoken:<token>
	user, pass, hasBasic := req.BasicAuth()
	assert.True(t, hasBasic, "GCP docker should use Basic auth")
	assert.Equal(t, "oauth2accesstoken", user, "GCP docker should use oauth2accesstoken as username")
	assert.Equal(t, "__gcp_token__", pass, "GCP docker should use token as password")
	assert.Empty(t, req.Header.Get("X-Api-Key"), "GCP should not set X-Api-Key")
}

func mockAWSOIDC(t *testing.T, region, token string) {
	t.Helper()
	httpmock.RegisterResponder("GET", "https://token.actions.example.com",
		httpmock.NewStringResponder(200, `{"count": 1, "value": "sometoken"}`))
	httpmock.RegisterResponder("POST", "https://sts.amazonaws.com",
		httpmock.NewStringResponder(200, `<?xml version="1.0" encoding="UTF-8"?>
			<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
			  <AssumeRoleWithWebIdentityResult>
			    <Credentials>
			      <AccessKeyId>ASIA_TEST_ACCESS_KEY</AccessKeyId>
			      <SecretAccessKey>TEST_SECRET_ACCESS_KEY</SecretAccessKey>
			      <SessionToken>TEST_SESSION_TOKEN</SessionToken>
			      <Expiration>2024-12-31T23:59:59Z</Expiration>
			    </Credentials>
			  </AssumeRoleWithWebIdentityResult>
			</AssumeRoleWithWebIdentityResponse>`))
	httpmock.RegisterResponder("POST", "https://codeartifact."+region+".amazonaws.com/v1/authorization-token",
		httpmock.NewStringResponder(200, `{"authorizationToken": "`+token+`", "expiration": 1E5}`))
}

func awsCred(region, url string) config.Credential {
	return config.Credential{
		"type":         "test_registry",
		"aws-region":   region,
		"account-id":   "123456789012",
		"role-name":    "my-role",
		"domain":       "my-domain",
		"domain-owner": "123456789012",
		"url":          url,
	}
}

func TestOIDCRegistry_TryAuth_AWS_UsesBearer(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockAWSOIDC(t, "us-east-1", "__aws_token__")

	r := NewOIDCRegistry(testHTTPClient)

	cred := awsCred("us-east-1", "https://my-domain-123456789012.d.codeartifact.us-east-1.amazonaws.com/pypi/my-repo/simple")
	r.Register(cred, []string{"url"}, "test registry")

	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://my-domain-123456789012.d.codeartifact.us-east-1.amazonaws.com/pypi/my-repo/simple/some-package/", nil)
	ok := r.TryAuth(req, nil)

	assert.True(t, ok, "AWS OIDC should authenticate")
	assert.Equal(t, "Bearer __aws_token__", req.Header.Get("Authorization"), "AWS non-cargo should use Bearer")
}

func TestOIDCRegistry_TryAuth_AWS_CargoUsesRawToken(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockAWSOIDC(t, "us-east-1", "__aws_token__")

	r := NewOIDCRegistry(testHTTPClient)

	cred := awsCred("us-east-1", "https://my-domain-123456789012.d.codeartifact.us-east-1.amazonaws.com/cargo/my-repo/")
	r.Register(cred, []string{"url"}, "cargo registry")

	for _, url := range []string{
		"https://my-domain-123456789012.d.codeartifact.us-east-1.amazonaws.com/cargo/my-repo/config.json",
		"https://my-domain-123456789012.d.codeartifact.us-east-1.amazonaws.com/cargo/my-repo/crates/some-crate/1.0.0",
	} {
		req := httptest.NewRequestWithContext(t.Context(), "GET", url, nil)
		ok := r.TryAuth(req, nil)

		assert.True(t, ok, "AWS OIDC should authenticate cargo: "+url)
		// CodeArtifact's cargo endpoint rejects "Bearer <token>"
		assert.Equal(t, "__aws_token__", req.Header.Get("Authorization"), "AWS cargo should use the bare token: "+url)
	}
}

func TestOIDCRegistry_Register_IndexURLField(t *testing.T) {
	setupOIDCEnv(t)
	r := NewOIDCRegistry(testHTTPClient)

	cred := azureCred("tenant-1", "client-1")
	cred["index-url"] = "https://pkgs.dev.azure.com/org/_packaging/feed/pypi/simple"

	_, key, ok := r.Register(cred, []string{"index-url", "url"}, "python index")

	assert.True(t, ok)
	assert.Equal(t, "https://pkgs.dev.azure.com/org/_packaging/feed/pypi/simple", key)
}

func TestOIDCRegistry_TryAuth_URLWithoutProtocol(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockAzureOIDC(t, "tenant-1", "__test_token__")

	r := NewOIDCRegistry(testHTTPClient)

	cred := azureCred("tenant-1", "client-1")
	cred["url"] = "registry.example.com/packages"
	r.Register(cred, []string{"url"}, "test registry")

	req := httptest.NewRequestWithContext(t.Context(), "GET", "https://registry.example.com/packages/something", nil)
	ok := r.TryAuth(req, nil)

	assert.True(t, ok, "URL without protocol should be handled by ParseURLLax")
	assert.Equal(t, "Bearer __test_token__", req.Header.Get("Authorization"))
}

func TestOIDCRegistry_RegisterURL_MultipleOnSameHost(t *testing.T) {
	setupOIDCEnv(t)
	httpmock.Activate()
	defer httpmock.DeactivateAndReset()
	mockAzureOIDC(t, "tenant-1", "__test_token__")

	r := NewOIDCRegistry(testHTTPClient)

	cred := azureCredWithURL("tenant-1", "client-1", "https://nuget.example.com/v3/index.json")
	oidcCred, _, ok := r.Register(cred, []string{"url"}, "nuget feed")
	require.True(t, ok)

	// Register additional discovered resource URLs (nuget pattern)
	r.RegisterURL("https://nuget.example.com/v3/package-content", oidcCred, "nuget resource")
	r.RegisterURL("https://nuget.example.com/v3/registrations", oidcCred, "nuget resource")

	// All three paths should authenticate
	for _, path := range []string{"/v3/index.json", "/v3/package-content/Some.Package/1.0.0", "/v3/registrations/some.package/index.json"} {
		req := httptest.NewRequestWithContext(t.Context(), "GET", "https://nuget.example.com"+path, nil)
		ok := r.TryAuth(req, nil)
		assert.True(t, ok, "should authenticate: "+path)
		assert.Equal(t, "Bearer __test_token__", req.Header.Get("Authorization"))
	}
}

func TestOIDCRegistry_Register_NoDuplicateEntries(t *testing.T) {
	setupOIDCEnv(t)

	r := NewOIDCRegistry(testHTTPClient)

	cred1 := azureCredWithURL("tenant-1", "client-1", "https://registry.example.com/packages")
	cred2 := azureCredWithURL("tenant-2", "client-2", "https://registry.example.com/packages")

	var logBuf bytes.Buffer
	testhelpers.CaptureStandardLog(t, &logBuf)

	oidcCred1, key1, ok1 := r.Register(cred1, []string{"url"}, "test registry")
	oidcCred2, key2, ok2 := r.Register(cred2, []string{"url"}, "test registry")

	// Both should return ok=true (credential is registered or already present)
	assert.True(t, ok1, "first registration should succeed")
	assert.True(t, ok2, "duplicate registration should still return ok=true")
	assert.NotNil(t, oidcCred1)
	assert.NotNil(t, oidcCred2)
	assert.Equal(t, key1, key2, "both should resolve to the same key")

	r.mutex.RLock()
	entries := r.byHost["registry.example.com"]
	r.mutex.RUnlock()

	assert.Equal(t, 1, len(entries), "duplicate path+port should not create a second entry")

	// First-wins: the stored credential should be from tenant-1
	assert.Equal(t, "tenant-1",
		entries[0].credential.parameters.(*AzureOIDCParameters).TenantID,
		"first credential should be retained (first-wins)")

	// Verify logging: "registered" only once, "skipping duplicate" for the second
	logOutput := logBuf.String()
	assert.Equal(t, 1, strings.Count(logOutput, "registered azure OIDC credentials for test registry"),
		"should log 'registered' only once")
	assert.Contains(t, logOutput, "skipping duplicate OIDC credential",
		"should log that duplicate was skipped")
}
