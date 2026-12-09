package handlers

import (
	"bytes"
	_ "embed"
	"fmt"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// egressDefaultsYAML holds the allowlist defaults. It is the single source of
// truth for the GitHub infrastructure domains and per-ecosystem registry hosts;
// see the file itself for the matching convention and provenance notes.
//
//go:embed egress_allowlist_defaults.yaml
var egressDefaultsYAML []byte

// egressDefaults is the parsed representation of egress_allowlist_defaults.yaml.
type egressDefaults struct {
	GithubInfraDomains         []string                     `yaml:"github_infra_domains"`
	SharedRegistryDomains      []string                     `yaml:"shared_registry_domains"`
	EcosystemDefaultDomains    map[string][]string          `yaml:"ecosystem_default_domains"`
	RegistryRedirectDerivation []registryRedirectDerivation `yaml:"registry_redirect_derivations"`
}

var (
	// githubInfraDomains are the GitHub/Dependabot infrastructure domains that
	// are always allowed, regardless of ecosystem.
	githubInfraDomains []string

	// sharedRegistryDomains are third-party registry/artifact providers that
	// serve many ecosystems at once (e.g. JFrog, CodeArtifact, Azure Artifacts).
	// They are applied to every job, like allEcosystemDomains, but are kept in a
	// separate list because they do not belong to any single ecosystem.
	sharedRegistryDomains []string

	// ecosystemDefaultDomains maps each Dependabot ecosystem to the public
	// registry/CDN hosts it needs. Retained for provenance/documentation; the
	// handler applies the union (allEcosystemDomains), not a per-key lookup.
	ecosystemDefaultDomains map[string][]string

	// allEcosystemDomains is the deduplicated union of every ecosystem's
	// defaults, applied to all jobs. We intentionally do not partition by
	// PACKAGE_MANAGER: launchers do not reliably set it, and multi-ecosystem
	// jobs need several ecosystems at once. All entries are trusted public
	// registries, so the loss of cross-ecosystem isolation is negligible versus
	// the exfiltration protection (unknown hosts are still blocked).
	allEcosystemDomains []string
)

func init() {
	var defaults egressDefaults
	if err := decodeEgressDefaults(egressDefaultsYAML, &defaults); err != nil {
		panic(fmt.Sprintf("parsing egress_allowlist_defaults.yaml: %v", err))
	}

	githubInfraDomains = defaults.GithubInfraDomains
	sharedRegistryDomains = defaults.SharedRegistryDomains
	ecosystemDefaultDomains = defaults.EcosystemDefaultDomains
	registryRedirectDerivations = defaults.RegistryRedirectDerivation

	seen := make(map[string]struct{})
	for _, hosts := range ecosystemDefaultDomains {
		for _, host := range hosts {
			if _, ok := seen[host]; ok {
				continue
			}

			seen[host] = struct{}{}
			allEcosystemDomains = append(allEcosystemDomains, host)
		}
	}
	slices.Sort(allEcosystemDomains)

	// Fail fast on malformed glob patterns in the embedded defaults rather than
	// silently never-matching them at request time.
	validateGlobDefaults(githubInfraDomains)
	validateGlobDefaults(sharedRegistryDomains)
	validateGlobDefaults(allEcosystemDomains)

	if err := validateRegistryRedirectDerivations(registryRedirectDerivations); err != nil {
		panic(fmt.Sprintf("invalid registry_redirect_derivations in egress_allowlist_defaults.yaml: %v", err))
	}
}

func decodeEgressDefaults(data []byte, defaults *egressDefaults) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	return decoder.Decode(defaults)
}

// validateRegistryRedirectDerivations rejects derivations that dynamic-host
// matching cannot honour. Derived hosts are matched exactly, so a glob or
// leading-dot entry there would silently never match; a glob in credentialHost
// would be compared literally and likewise never fire. Each
// redirect_target_patterns entry must be a single-label glob over a literal
// domain; see validateRedirectTargetPattern.
func validateRegistryRedirectDerivations(derivations []registryRedirectDerivation) error {
	for _, d := range derivations {
		if d.CredentialHost == "" || d.CredentialHost == "." {
			return fmt.Errorf("credential_host must not be empty")
		}
		if isGlobPattern(d.CredentialHost) {
			return fmt.Errorf("credential_host %q must be an exact host or a leading-dot domain, not a glob", d.CredentialHost)
		}
		if len(d.Derived) == 0 && len(d.RedirectTargetPatterns) == 0 {
			return fmt.Errorf("credential_host %q has no derived hosts or redirect targets", d.CredentialHost)
		}
		if d.RedirectSourcePathSegments < 0 || (d.RedirectSourcePathSegments > 0 && len(d.RedirectTargetPatterns) == 0) {
			return fmt.Errorf("credential_host %q has invalid redirect_source_path_segments", d.CredentialHost)
		}
		if len(d.RedirectTargetPatterns) > 0 && d.RedirectSourcePathSegments == 0 &&
			credentialHostCoversStaticEgressHost(d.CredentialHost) {
			return fmt.Errorf("credential_host %q is shared and requires redirect_source_path_segments", d.CredentialHost)
		}
		for _, pattern := range d.RedirectTargetPatterns {
			if err := validateRedirectTargetPattern(pattern); err != nil {
				return fmt.Errorf("redirect target %q (credential_host %q): %w", pattern, d.CredentialHost, err)
			}
		}
		for _, host := range d.Derived {
			if host == "" {
				return fmt.Errorf("credential_host %q has an empty derived host", d.CredentialHost)
			}
			if isGlobPattern(host) || strings.HasPrefix(host, ".") {
				return fmt.Errorf("derived host %q (credential_host %q) must be an exact host: derived hosts are matched exactly", host, d.CredentialHost)
			}
		}
	}
	return nil
}

func isStaticEgressHost(host string) bool {
	for _, entries := range [][]string{githubInfraDomains, sharedRegistryDomains, allEcosystemDomains} {
		for _, entry := range entries {
			if hostMatchesAllowlistEntry(host, entry) {
				return true
			}
		}
	}
	return false
}

func credentialHostCoversStaticEgressHost(credentialHost string) bool {
	if !strings.HasPrefix(credentialHost, ".") {
		return isStaticEgressHost(credentialHost)
	}

	credentialDomain := strings.TrimPrefix(credentialHost, ".")
	for _, entries := range [][]string{githubInfraDomains, sharedRegistryDomains, allEcosystemDomains} {
		for _, entry := range entries {
			switch {
			case strings.HasPrefix(entry, "."):
				staticDomain := strings.TrimPrefix(entry, ".")
				if domainsOverlap(credentialDomain, staticDomain) {
					return true
				}
			case isGlobPattern(entry):
				wildcard := strings.LastIndexAny(entry, "*?[")
				staticDomain := strings.Trim(entry[wildcard+1:], ".")
				if strings.Contains(staticDomain, ".") && domainsOverlap(credentialDomain, staticDomain) {
					return true
				}
			case entry == credentialDomain || strings.HasSuffix(entry, "."+credentialDomain):
				return true
			}
		}
	}
	return false
}

func domainsOverlap(a, b string) bool {
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

// validateRedirectTargetPattern requires "<label glob>.<literal domain>" where
// the domain has at least two labels and the label glob uses only "*" and "?"
// around at least one literal character. Character classes and escapes are
// rejected so that the literal cannot be hidden inside one (e.g. "[a-z]*").
func validateRedirectTargetPattern(pattern string) error {
	labelPattern, domain, ok := strings.Cut(pattern, ".")
	if !ok || labelPattern == "" || !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return fmt.Errorf("must be a single-label glob over a domain of at least two labels")
	}
	if isGlobPattern(domain) {
		return fmt.Errorf("domain %q must be literal", domain)
	}
	if strings.ContainsAny(labelPattern, `[]\`) {
		return fmt.Errorf("label glob %q may use only * and ?", labelPattern)
	}
	minLength := 0
	for _, c := range labelPattern {
		switch {
		case c == '*':
			continue
		case c == '?':
			minLength++
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
			minLength++
		default:
			return fmt.Errorf("label glob %q contains a character that is invalid in a DNS label", labelPattern)
		}
	}
	if minLength == 0 || minLength > 63 || labelPattern[0] == '-' || labelPattern[len(labelPattern)-1] == '-' {
		return fmt.Errorf("label glob %q cannot match a valid DNS label", labelPattern)
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("domain %q must contain valid DNS labels", domain)
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("domain %q must contain valid DNS labels", domain)
			}
		}
	}
	if strings.Trim(labelPattern, "*?") == "" {
		return fmt.Errorf("label glob %q must contain a literal character", labelPattern)
	}
	if pattern != strings.ToLower(pattern) {
		return fmt.Errorf("must be lower-case")
	}
	return validateGlobPattern(pattern)
}

// validateGlobDefaults panics if any glob entry is not a valid path.Match
// pattern. This runs from init (package initialization), so a malformed glob
// fails at program startup — and in `go test` — rather than at `go build` time
// (init is not executed by the compiler). Failing here beats silently
// never-matching (and thus dropping a host we meant to allow) at request time.
func validateGlobDefaults(entries []string) {
	for _, entry := range entries {
		if !isGlobPattern(entry) {
			continue
		}
		if err := validateGlobPattern(entry); err != nil {
			panic(fmt.Sprintf("invalid glob in egress_allowlist_defaults.yaml: %q: %v", entry, err))
		}
	}
}

// validateGlobPattern reports whether pattern is a syntactically valid
// path.Match pattern. path.Match scans the remainder of the pattern for syntax
// errors even after an earlier segment fails to match, so probing with any
// sample (here the empty string) surfaces ErrBadPattern for malformed patterns
// such as "foo*bar[" (an unterminated character class). We validate against the
// exact matcher used at request time, so the two can never disagree.
func validateGlobPattern(pattern string) error {
	_, err := path.Match(pattern, "")
	return err
}
