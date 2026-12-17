package handlers

import (
	"net/http"
	"time"

	"github.com/elazarl/goproxy"

	"github.com/dependabot/proxy/internal/config"
	"github.com/dependabot/proxy/internal/helpers"
	"github.com/dependabot/proxy/internal/logging"
	"github.com/dependabot/proxy/internal/oidc"
)

// HelmRegistryHandler handles requests to helm registries, adding auth.
type HelmRegistryHandler struct {
	credentials  []helmRegistryCredentials
	oidcRegistry *oidc.OIDCRegistry
	transport    http.RoundTripper
	tokenTimeout time.Duration
}

type helmRegistryCredentials struct {
	registry string
	username string
	password string
}

// NewHelmRegistryHandler returns a new HelmRegistryHandler.
func NewHelmRegistryHandler(creds config.Credentials, client *http.Client) *HelmRegistryHandler {
	handler := HelmRegistryHandler{
		credentials:  []helmRegistryCredentials{},
		oidcRegistry: oidc.NewOIDCRegistry(client),
		transport:    client.Transport,
		tokenTimeout: client.Timeout,
	}

	for _, cred := range creds {
		if cred["type"] != "helm_registry" {
			continue
		}

		registry := cred.GetString("registry")
		if registry == "" {
			registry = cred.Host()
		}

		// OIDC credentials are not used as static credentials.
		if oidcCred, _, _ := handler.oidcRegistry.Register(cred, []string{"registry"}, "helm registry"); oidcCred != nil {
			continue
		}

		// An anonymous registry is allowlisted by its registry field but must not
		// have an empty Authorization header attached to its requests.
		if credentialIsAnonymous(cred) {
			continue
		}

		helmCred := helmRegistryCredentials{
			registry: registry,
			username: cred.GetString("username"),
			password: cred.GetString("password"),
		}
		handler.credentials = append(handler.credentials, helmCred)
	}

	return &handler
}

// HandleRequest adds auth to a helm registry request
func (h *HelmRegistryHandler) HandleRequest(req *http.Request, proxyCtx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
	if req.URL.Scheme != "https" || !helpers.MethodPermitted(req, "GET", "HEAD") {
		return req, nil
	}

	// Try OIDC credentials first. ACR needs the OCI token flow, as in the
	// Docker registry handler.
	oidcCredential := h.oidcRegistry.CredentialForRequest(req)
	if oidcCredential != nil && oidcCredential.IsACR() {
		if _, ok := proxyCtx.RoundTripper.(*dockerRegistryRoundTripper); ok {
			return req, nil
		}
		if tryACRTokenFlow(req, proxyCtx, oidcCredential, h.transport, h.tokenTimeout, "helm registry") {
			return req, nil
		}
	} else if h.oidcRegistry.TryAuthCredential(req, proxyCtx, oidcCredential) {
		return req, nil
	}

	// Fall back to static credentials
	for _, cred := range h.credentials {
		if !helpers.UrlMatchesRequest(req, cred.registry, true) {
			continue
		}

		logging.RequestLogf(proxyCtx, "* authenticating helm registry request (host: %s)", req.URL.Hostname())
		helpers.SetBasicAuthorization(req, cred.username, cred.password)

		return req, nil
	}

	return req, nil
}
