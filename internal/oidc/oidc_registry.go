package oidc

import (
	"net/http"
	"strings"
	"sync"

	"github.com/elazarl/goproxy"

	"github.com/dependabot/proxy/internal/config"
	"github.com/dependabot/proxy/internal/helpers"
	"github.com/dependabot/proxy/internal/logging"
)

// OIDCRegistry stores OIDC credentials indexed by host, with path-based
// matching within each host bucket. This structure provides O(1) host lookup
// and avoids key collisions when multiple registries share a host with
// different paths.
type OIDCRegistry struct {
	byHost map[string][]oidcEntry
	mutex  sync.RWMutex
	client *http.Client
}

type oidcEntry struct {
	path        string // Canonical URL path prefix, e.g. "/org/_packaging/feed-A/npm/registry"
	port        string // port, defaults to "443"
	specificity int
	credential  *OIDCCredential
}

// NewOIDCRegistry creates an empty registry. client is used for every outbound
// OIDC request and must use the same restricted transport as the proxy.
func NewOIDCRegistry(client *http.Client) *OIDCRegistry {
	if err := validateHTTPClient(client); err != nil {
		panic(err)
	}
	return &OIDCRegistry{
		byHost: make(map[string][]oidcEntry),
		client: client,
	}
}

// Register attempts to create an OIDC credential from the config and store it.
// urlFields are checked in order for a URL (preserving host + path);
// falls back to cred.Host() (hostname only) as last resort.
//
// Returns:
//   - (credential, key, true)  if an OIDC credential was created and registered
//   - (credential, "", false)  if OIDC-configured but no URL or host could be resolved
//   - (nil, "", false)         if the credential is not OIDC-configured
func (r *OIDCRegistry) Register(
	cred config.Credential,
	urlFields []string,
	registryType string,
) (*OIDCCredential, string, bool) {
	oidcCredential, _ := CreateOIDCCredential(cred, r.client)
	if oidcCredential == nil {
		return nil, "", false
	}

	// Resolve the key: prefer URL fields (preserves path), fall back to host
	var key string
	for _, field := range urlFields {
		if v := cred.GetString(field); v != "" {
			key = v
			break
		}
	}
	if key == "" {
		key = cred.Host()
	}
	if key == "" {
		return oidcCredential, "", false
	}

	if !r.addEntry(key, oidcCredential, registryType) {
		return oidcCredential, "", false
	}

	return oidcCredential, key, true
}

// RegisterURL adds an already-created credential under a URL.
// Used by nuget to register HTTP-discovered resource URLs that
// should share the same OIDC credential as the primary feed URL.
func (r *OIDCRegistry) RegisterURL(url string, cred *OIDCCredential, registryType string) {
	if url == "" || cred == nil {
		return
	}
	r.addEntry(url, cred, registryType)
}

// TryAuth finds the matching OIDC credential for the request and
// sets the appropriate auth header.
//
// Callers are responsible for scheme and method checks (e.g. HTTPS-only,
// GET/HEAD only) before calling TryAuth.
//
// Lookup:
//  1. Find the host bucket via map lookup (exact hostname match)
//  2. Within that bucket, find the entry whose stored path is a
//     prefix of the request path
//
// Returns true if the request was authenticated, false otherwise.
func (r *OIDCRegistry) TryAuth(req *http.Request, proxyCtx *goproxy.ProxyCtx) bool {
	return r.TryAuthCredential(req, proxyCtx, r.CredentialForRequest(req))
}

// CredentialForRequest returns the most specific OIDC credential matching the
// request host, port, and path.
func (r *OIDCRegistry) CredentialForRequest(req *http.Request) *OIDCCredential {
	host := strings.ToLower(helpers.GetHost(req))
	reqPort := req.URL.Port()
	if reqPort == "" {
		reqPort = "443"
	}

	r.mutex.RLock()
	entries := append([]oidcEntry(nil), r.byHost[host]...)
	r.mutex.RUnlock()

	if len(entries) == 0 {
		return nil
	}

	// Find the most specific matching entry: host is already matched,
	// select the entry with the most canonical path segments.
	var matched *OIDCCredential
	bestSpecificity := -1
	for i := range entries {
		e := &entries[i]
		if e.port != reqPort {
			continue
		}
		if !helpers.PathMatches(req.URL.EscapedPath(), e.path) {
			continue
		}
		if e.specificity > bestSpecificity {
			matched = e.credential
			bestSpecificity = e.specificity
		}
	}

	return matched
}

// TryAuthCredential authenticates a request with a known OIDC credential.
// Handlers use this when they have their own safe matching rule but want the
// provider-specific OIDC header behavior to stay centralized here.
func (r *OIDCRegistry) TryAuthCredential(req *http.Request, proxyCtx *goproxy.ProxyCtx, credential *OIDCCredential) bool {
	if credential == nil {
		return false
	}

	host := strings.ToLower(helpers.GetHost(req))
	token, err := GetOrRefreshOIDCToken(credential, req.Context())
	if err != nil {
		logging.RequestLogf(proxyCtx, "* failed to get %s token via OIDC for %s: %v", credential.Provider(), host, err)
		return false
	}

	switch credential.parameters.(type) {
	case *CloudsmithOIDCParameters:
		logging.RequestLogf(proxyCtx, "* authenticating request with OIDC API key (host: %s)", host)
		helpers.ReplaceAuthorization(req, "X-Api-Key", token)
	case *GCPOIDCParameters:
		if strings.HasSuffix(host, "-docker.pkg.dev") {
			logging.RequestLogf(proxyCtx, "* authenticating request with OIDC oauth2accesstoken (host: %s)", host)
			helpers.SetBasicAuthorization(req, "oauth2accesstoken", token)
		} else {
			logging.RequestLogf(proxyCtx, "* authenticating request with OIDC token (host: %s)", host)
			helpers.SetBearerAuthorization(req, token)
		}
	case *AWSOIDCParameters:
		if isCodeArtifactCargoRequest(host, req.URL.Path) {
			// Cargo sends a registry token as the whole Authorization header, and
			// CodeArtifact's cargo endpoint answers "Bearer <token>" with a 401.
			logging.RequestLogf(proxyCtx, "* authenticating request with OIDC cargo token (host: %s)", host)
			helpers.SetRawAuthorization(req, token)
		} else {
			logging.RequestLogf(proxyCtx, "* authenticating request with OIDC token (host: %s)", host)
			helpers.SetBearerAuthorization(req, token)
		}
	default:
		logging.RequestLogf(proxyCtx, "* authenticating request with OIDC token (host: %s)", host)
		helpers.SetBearerAuthorization(req, token)
	}

	return true
}

// isCodeArtifactCargoRequest reports whether a request is for an AWS
// CodeArtifact cargo registry. Its index, API and download URLs all sit under
// https://<domain>-<owner>.d.codeartifact.<region>.amazonaws.com/cargo/<repository>/
func isCodeArtifactCargoRequest(host, path string) bool {
	return strings.Contains(host, ".d.codeartifact.") && strings.HasPrefix(path, "/cargo/")
}

// addEntry parses a URL or hostname string and adds a credential entry
// to the appropriate host bucket. Returns true if the credential is stored
// (either newly added or already present from a prior registration).
// Returns false only when the URL cannot be parsed.
// Duplicates with the same path and port are skipped (first-wins).
func (r *OIDCRegistry) addEntry(urlOrHost string, cred *OIDCCredential, registryType string) bool {
	host, path, port := parseRegistryURL(urlOrHost)
	if host == "" {
		logging.RequestLogf(nil, "failed to parse OIDC credential URL: %s", urlOrHost)
		return false
	}
	specificity := strings.Count(path, "/")
	r.mutex.Lock()
	defer r.mutex.Unlock()

	for _, e := range r.byHost[host] {
		if e.path == path && e.port == port {
			// First-wins: the credential already stored for this path+port
			// will be used; the new one is discarded.
			logging.RequestLogf(nil, "skipping duplicate OIDC credential for %s (path: %s)", host, path)
			return true
		}
	}

	r.byHost[host] = append(r.byHost[host], oidcEntry{
		path:        path,
		port:        port,
		specificity: specificity,
		credential:  cred,
	})

	logging.RequestLogf(nil, "registered %s OIDC credentials for %s: %s", cred.Provider(), registryType, urlOrHost)
	return true
}

// parseRegistryURL extracts host, path, and port from a URL or hostname string.
// For hostname-only input, path is empty and port defaults to "443".
func parseRegistryURL(urlOrHost string) (host, path, port string) {
	parsed, err := helpers.ParseURLLax(urlOrHost)
	if err != nil {
		return "", "", ""
	}

	host = strings.ToLower(parsed.Hostname())
	path, ok := helpers.CanonicalPath(parsed.EscapedPath())
	if !ok {
		return "", "", ""
	}
	port = parsed.Port()
	if port == "" {
		port = "443"
	}

	return host, path, port
}
