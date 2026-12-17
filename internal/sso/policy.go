package sso

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
)

// LoginPolicy is an optional instance-wide restriction on organisation SSO.
// It cannot grant membership or replace domain ownership verification.
type LoginPolicy struct {
	Issuer    string   `json:"issuer"`
	ClientID  string   `json:"client_id"`
	Domains   []string `json:"domains"`
	Groups    []string `json:"groups"`
	LocalOnly []string `json:"local_only"`
}

var errPolicy = errors.New("sso: login denied by instance policy")

func ParseLoginPolicy(raw string) (*LoginPolicy, error) {
	if raw == "" {
		return nil, nil
	}
	invalid := errors.New("invalid COVEY_SSO_LOGIN_POLICY")
	var p LoginPolicy
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
		return nil, invalid
	}
	u, err := url.Parse(p.Issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(p.Issuer, "/") || strings.TrimSpace(p.ClientID) == "" || len(p.Domains) == 0 || len(p.Groups) == 0 {
		return nil, invalid
	}
	for _, v := range p.Domains {
		if !validDomain(v) || NormalizeDomain(v) != v {
			return nil, invalid
		}
	}
	for _, v := range p.Groups {
		if strings.TrimSpace(v) != v || v == "" || strings.Contains(v, "*") {
			return nil, invalid
		}
	}
	for _, v := range p.LocalOnly {
		if v != strings.ToLower(strings.TrimSpace(v)) || strings.Count(v, "@") != 1 || strings.HasPrefix(v, "@") || !validDomain(DomainOf(v)) {
			return nil, invalid
		}
	}
	return &p, nil
}

func (p *LoginPolicy) provider(cfg Config) error {
	if p != nil && (cfg.Issuer != p.Issuer || cfg.ClientID != p.ClientID) {
		return errPolicy
	}
	return nil
}

func (p *LoginPolicy) allow(c claims) error {
	if p == nil {
		return nil
	}
	email := strings.ToLower(strings.TrimSpace(c.Email))
	if c.EmailVerified == nil || !*c.EmailVerified || strings.HasPrefix(email, "@") || strings.Count(email, "@") != 1 || !slices.Contains(p.Domains, DomainOf(email)) || slices.Contains(p.LocalOnly, email) {
		return errPolicy
	}
	var groups []string
	if json.Unmarshal(c.Groups, &groups) != nil {
		return errPolicy
	}
	for _, g := range groups {
		if slices.Contains(p.Groups, g) {
			return nil
		}
	}
	return errPolicy
}

func (p *LoginPolicy) accountAllowed(stored, asserted string, admin bool) bool {
	return p == nil || (!admin && strings.EqualFold(stored, asserted))
}
