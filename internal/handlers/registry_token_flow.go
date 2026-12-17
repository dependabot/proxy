package handlers

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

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
	if !credential.ACRTokenAllowedForHost(host) {
		logging.RequestLogf(proxyCtx, "* not sending ACR refresh token to a different host (host: %s)", host)
		return false
	}

	token, err := oidc.GetOrRefreshOIDCToken(credential, req.Context())
	if err != nil {
		logging.RequestLogf(proxyCtx, "* failed to get %s token via OIDC for %s: %v", credential.Provider(), host, err)
		return false
	}

	logging.RequestLogf(proxyCtx, "* authenticating %s request with OIDC ACR refresh token (host: %s)", registryType, host)
	origin := &acrOriginTransport{next: next, host: host}
	setTokenFlowRoundTripper(req, proxyCtx, origin, "", oidc.ACRRefreshTokenUsername, token)
	return true
}

// acrOriginTransport only lets requests to the registry's HTTPS origin through.
// The token challenge realm and its redirects come from the server, so this
// keeps the ACR refresh token from going to another host or over HTTP.
type acrOriginTransport struct {
	next http.RoundTripper
	host string
}

func (t *acrOriginTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	port := req.URL.Port()
	if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Hostname(), t.host) || (port != "" && port != "443") {
		return nil, fmt.Errorf("refusing to send ACR credentials to %s://%s, expected https://%s", req.URL.Scheme, req.URL.Host, t.host)
	}
	return t.next.RoundTrip(req)
}
