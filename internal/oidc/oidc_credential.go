package oidc

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dependabot/proxy/internal/config"
	"github.com/dependabot/proxy/internal/helpers"
)

type OIDCParameters interface {
	Name() string
}

type AzureOIDCParameters struct {
	TenantID string
	ClientID string
	// ACRRegistry is the ACR login server (e.g. myregistry.azurecr.io), or ""
	// for Azure DevOps. ACR needs a different scope and a token exchange.
	ACRRegistry string
}

func (a *AzureOIDCParameters) Name() string {
	return "azure"
}

type JFrogOIDCParameters struct {
	JFrogURL            string
	ProviderName        string
	Audience            string
	IdentityMappingName string
}

func (j *JFrogOIDCParameters) Name() string {
	return "jfrog"
}

type AWSOIDCParameters struct {
	Region      string
	AccountID   string
	RoleName    string
	Audience    string
	Domain      string
	DomainOwner string
}

func (a *AWSOIDCParameters) Name() string {
	return "aws"
}

type CloudsmithOIDCParameters struct {
	OrgName     string
	ServiceSlug string
	ApiHost     string
	Audience    string
}

func (c *CloudsmithOIDCParameters) Name() string {
	return "cloudsmith"
}

type GCPOIDCParameters struct {
	WorkloadIdentityProvider string
	ServiceAccount           string // "" => direct WIF (no impersonation)
	Audience                 string
}

func (g *GCPOIDCParameters) Name() string {
	return "gcp"
}

type OIDCCredential struct {
	parameters  OIDCParameters
	cachedToken string
	tokenExpiry time.Time
	isRejected  bool
	mutex       sync.RWMutex
	httpClient  *http.Client
}

func (c *OIDCCredential) Provider() string {
	return c.parameters.Name()
}

// IsACR reports whether the credential's token is an ACR refresh token. Send
// it as the password of ACRRefreshTokenUsername, not as a bearer token.
func (c *OIDCCredential) IsACR() bool {
	params, ok := c.parameters.(*AzureOIDCParameters)
	return ok && params.ACRRegistry != ""
}

// ACRTokenAllowedForURL reports whether the ACR refresh token may be sent to
// u. The token is only for https://<login server> on the default port.
func (c *OIDCCredential) ACRTokenAllowedForURL(u *url.URL) bool {
	params, ok := c.parameters.(*AzureOIDCParameters)
	if !ok || params.ACRRegistry == "" || u == nil {
		return false
	}
	port := u.Port()
	return u.Scheme == "https" && strings.EqualFold(u.Hostname(), params.ACRRegistry) && (port == "" || port == "443")
}

// acrLoginServer returns the Azure Container Registry login server configured
// in cred, or "" if the credential does not point to a public-cloud ACR. All
// location fields must name the same host, so the token cannot go elsewhere.
func acrLoginServer(cred config.Credential) string {
	var loginServer string
	for _, key := range []string{"registry", "url", "host"} {
		value := cred.GetString(key)
		if value == "" {
			continue
		}
		parsed, err := helpers.ParseURLLax(value)
		if err != nil {
			return ""
		}
		host := strings.ToLower(parsed.Hostname())
		if host == "" || (loginServer != "" && host != loginServer) {
			return ""
		}
		loginServer = host
	}
	if !strings.HasSuffix(loginServer, acrHostSuffix) || len(loginServer) == len(acrHostSuffix) {
		return ""
	}
	return loginServer
}

func CreateOIDCCredential(cred config.Credential, client *http.Client) (*OIDCCredential, error) {
	if err := validateHTTPClient(client); err != nil {
		return nil, err
	}
	if !IsOIDCConfigured() {
		return nil, fmt.Errorf("OIDC is not configured")
	}

	var parameters OIDCParameters

	// azure values
	tenantID := cred.GetString("tenant-id")
	clientID := cred.GetString("client-id")

	// jfrog values
	feedUrl := cred.GetString("url")
	jfrogOidcProviderName := cred.GetString("jfrog-oidc-provider-name")

	// aws values
	awsRegion := cred.GetString("aws-region")
	accountID := cred.GetString("account-id")
	roleName := cred.GetString("role-name")
	domain := cred.GetString("domain")
	domainOwner := cred.GetString("domain-owner")

	// cloudsmith values
	orgName := cred.GetString("namespace")
	serviceSlug := cred.GetString("service-slug")
	cloudsmithAudience := cred.GetString("audience")

	// gcp values
	workloadIdentityProvider := cred.GetString("workload-identity-provider")
	serviceAccount := cred.GetString("service-account")

	switch {
	case tenantID != "" && clientID != "":
		parameters = &AzureOIDCParameters{
			TenantID:    tenantID,
			ClientID:    clientID,
			ACRRegistry: acrLoginServer(cred),
		}
	case jfrogOidcProviderName != "" && feedUrl != "":
		// jfrog domain is extracted from feed url
		jfrogUrlParsed, err := url.Parse(feedUrl)
		if err != nil {
			return nil, fmt.Errorf("invalid jfrog url: %w", err)
		}
		parameters = &JFrogOIDCParameters{
			// required
			JFrogURL:     fmt.Sprintf("%s://%s", jfrogUrlParsed.Scheme, jfrogUrlParsed.Host),
			ProviderName: jfrogOidcProviderName,
			// optional
			Audience:            cred.GetString("audience"),
			IdentityMappingName: cred.GetString("identity-mapping-name"),
		}
	case awsRegion != "" && accountID != "" && roleName != "" && domain != "" && domainOwner != "":
		audience := cred.GetString("audience")
		if audience == "" {
			audience = "sts.amazonaws.com" // defaults to this
		}
		parameters = &AWSOIDCParameters{
			Region:      awsRegion,
			AccountID:   accountID,
			RoleName:    roleName,
			Audience:    audience,
			Domain:      domain,
			DomainOwner: domainOwner,
		}
	case orgName != "" && serviceSlug != "" && cloudsmithAudience != "":
		apiHost := cred.GetString("api-host")
		if apiHost == "" {
			apiHost = "api.cloudsmith.io"
		}
		parameters = &CloudsmithOIDCParameters{
			OrgName:     orgName,
			ServiceSlug: serviceSlug,
			ApiHost:     apiHost,
			Audience:    cloudsmithAudience,
		}
	case workloadIdentityProvider != "":
		audience := cred.GetString("audience")
		if audience == "" {
			audience = "//iam.googleapis.com/" + workloadIdentityProvider
		}
		parameters = &GCPOIDCParameters{
			WorkloadIdentityProvider: workloadIdentityProvider,
			ServiceAccount:           serviceAccount,
			Audience:                 audience,
		}
	}

	if parameters == nil {
		return nil, fmt.Errorf("OIDC parameters were not specified")
	}

	return &OIDCCredential{
		parameters: parameters,
		httpClient: client,
	}, nil
}

// GetOrRefreshOIDCToken gets a cached token or fetches a new one if expired
func GetOrRefreshOIDCToken(cred *OIDCCredential, ctx context.Context) (string, error) {
	if cred.isRejected {
		return "", fmt.Errorf("credential has been rejected due to previous authentication failure")
	}

	cred.mutex.RLock()
	if cred.cachedToken != "" && time.Now().Before(cred.tokenExpiry) {
		token := cred.cachedToken
		cred.mutex.RUnlock()
		return token, nil
	}
	cred.mutex.RUnlock()

	cred.mutex.Lock()
	defer cred.mutex.Unlock()

	if cred.cachedToken != "" && time.Now().Before(cred.tokenExpiry) {
		return cred.cachedToken, nil
	}

	var oidcAccessToken *OIDCAccessToken
	var err error
	switch params := cred.parameters.(type) {
	case *AzureOIDCParameters:
		if params.ACRRegistry != "" {
			oidcAccessToken, err = GetAzureACRRefreshToken(ctx, *params, cred.httpClient)
		} else {
			oidcAccessToken, err = GetAzureAccessTokenForDevOps(ctx, *params, cred.httpClient)
		}
	case *JFrogOIDCParameters:
		oidcAccessToken, err = GetJFrogAccessTokenForDevOps(ctx, *params, cred.httpClient)
	case *AWSOIDCParameters:
		oidcAccessToken, err = GetAWSAccessTokenForDevOps(ctx, *params, cred.httpClient)
	case *CloudsmithOIDCParameters:
		oidcAccessToken, err = GetCloudsmithAccessTokenForDevOps(ctx, *params, cred.httpClient)
	case *GCPOIDCParameters:
		oidcAccessToken, err = GetGCPAccessTokenForDevOps(ctx, *params, cred.httpClient)
	default:
		return "", fmt.Errorf("unsupported OIDC provider: %s", cred.Provider())
	}

	if err != nil {
		// Keep ACR retryable after a temporary failure of one of its token calls.
		if !cred.IsACR() || !isTemporaryTokenError(err) {
			cred.isRejected = true
		}
		return "", fmt.Errorf("failed to get %s access token: %w", cred.Provider(), err)
	}

	refreshBuffer := 5 * time.Minute
	if params, ok := cred.parameters.(*GCPOIDCParameters); ok && params.ServiceAccount == "" {
		// A five-minute buffer would mark fresh direct WIF tokens expired in the cache.
		refreshBuffer = gcpDirectWIFExpiryBuffer
	}

	cred.cachedToken = oidcAccessToken.Token
	cred.tokenExpiry = time.Now().Add(oidcAccessToken.ExpiresIn).Add(-refreshBuffer)

	return oidcAccessToken.Token, nil
}
