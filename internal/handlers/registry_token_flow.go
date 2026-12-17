package handlers

import (
	"fmt"
	"net/http"
	"net/url"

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
	origin := &acrOriginTransport{next: next, credential: credential}
	setTokenFlowRoundTripper(req, proxyCtx, origin, "", oidc.ACRRefreshTokenUsername, token)
	return true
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
