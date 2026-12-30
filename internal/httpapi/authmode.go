package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"covey/internal/accounts"
	"covey/internal/identity"
	"covey/internal/sso"
)

// AuthMode's zero value retains the per-organisation sign-in flow.
type AuthMode struct {
	domain   string
	recovery string
}

func ParseAuthMode(mode, domain, recovery string, policy *sso.LoginPolicy) (AuthMode, error) {
	if policy != nil && len(policy.SystemAdmins) > 0 && (mode != "sso_only" || recovery == "") {
		return AuthMode{}, errors.New("system_admin_identities requires sso_only and loopback recovery")
	}
	if (mode == "" || mode == "default") && domain == "" && recovery == "" {
		return AuthMode{}, nil
	}
	if mode != "sso_only" || domain == "" || sso.NormalizeDomain(domain) != domain || (policy != nil && !slices.Contains(policy.Domains, domain)) {
		return AuthMode{}, errors.New("expected COVEY_AUTH_MODE=sso_only with a verified COVEY_SSO_DEFAULT_DOMAIN allowed by the login policy")
	}
	if recovery != "" {
		host, port, err := net.SplitHostPort(recovery)
		n, e := strconv.ParseUint(port, 10, 16)
		if err != nil || host != "127.0.0.1" || e != nil || n == 0 || policy == nil || len(policy.LocalOnly) == 0 {
			return AuthMode{}, errors.New("COVEY_RECOVERY_LISTEN_ADDR requires 127.0.0.1:<port> and local_only in COVEY_SSO_LOGIN_POLICY")
		}
	}
	return AuthMode{domain, recovery}, nil
}

type recoveryKey struct{}

// ListenRecovery binds a separate socket. Never infer recovery from the
// peer address, Host or forwarding headers of the public listener.
func (m AuthMode) ListenRecovery() (net.Listener, error) {
	if m.recovery == "" {
		return nil, nil
	}
	return net.Listen("tcp4", m.recovery)
}

func RecoveryHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), recoveryKey{}, true)))
	})
}

func recoveryRequest(r *http.Request) bool { return r.Context().Value(recoveryKey{}) == true }

func (s *Server) recoveryEmail(email string) bool {
	return s.SSO != nil && s.SSO.LoginPolicy != nil && slices.Contains(s.SSO.LoginPolicy.LocalOnly, strings.ToLower(strings.TrimSpace(email)))
}

func (s *Server) permittedPrincipal(r *http.Request, p identity.Principal) bool {
	if s.AuthMode.domain == "" {
		return true
	}
	admin := p.PlatformRole == accounts.RoleSystemAdmin
	reserved := s.recoveryEmail(p.Email)
	if recoveryRequest(r) {
		return s.AuthMode.recovery != "" && admin && reserved
	}
	return !admin && !reserved
}

func (s *Server) localRegistration(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.AuthMode.domain != "" {
			writeSSORequired(w)
			return
		}
		next(w, r)
	}
}

// Validate the routing domain against the database, without contacting the IdP.
func (s *Server) CheckSignIn(ctx context.Context) error {
	if s.AuthMode.domain == "" {
		return nil
	}
	route, ok, err := s.SSO.DiscoverDomain(ctx, s.AuthMode.domain)
	if err != nil {
		return err
	}
	if !ok || !route.Required {
		return errors.New("COVEY_SSO_DEFAULT_DOMAIN must be verified with mandatory SSO")
	}
	return nil
}

const adminSessionPrefix = "oidc.operator."

// As for ordinary OIDC sessions, the database authenticates the hash of
// the ENTIRE cookie. The marker cannot be added to an existing session.
// Bind it to the policy that admitted this login so reloading a changed
// policy invalidates the privilege, even when the address stays the same.
// The browser receives neither the provider subject nor the policy.
func adminSessionToken(random string, policy *sso.LoginPolicy, email string) string {
	data, _ := json.Marshal(policy) // Only strings and slices of strings/identities.
	return adminSessionPrefix + random + "." + hashToken(random+"\x00"+email+"\x00"+string(data))
}

// Check the live link as well as the sign-in proof. The active seat can
// change, but the original identity must still belong to the same account
// in the organisation enforcing SSO for its verified domain.
func (s *Server) validAdminSession(r *http.Request, p identity.Principal, token string) bool {
	if s.AuthMode.domain == "" || s.AuthMode.recovery == "" || recoveryRequest(r) ||
		p.ViaAPIKey || p.PlatformRole != accounts.RoleUser || s.SSO == nil || s.SSO.LoginPolicy == nil {
		return false
	}
	policy := s.SSO.LoginPolicy
	random, _, ok := strings.Cut(strings.TrimPrefix(token, adminSessionPrefix), ".")
	email := strings.ToLower(p.Email)
	if !ok || len(random) != 64 || token != adminSessionToken(random, policy, email) {
		return false
	}
	for _, grant := range policy.SystemAdmins {
		if grant.Email != email {
			continue
		}
		var valid bool
		err := s.Pool.QueryRow(r.Context(), `SELECT EXISTS (
			SELECT 1 FROM account_identities i
			JOIN org_sso o ON o.org_id=i.org_id AND o.issuer=i.issuer
			JOIN org_sso_domains d ON d.org_id=i.org_id AND d.domain=$5
			JOIN humans h ON h.account_id=i.account_id AND h.org_id=i.org_id AND h.expires_at IS NULL
			WHERE i.account_id=$1 AND i.issuer=$2 AND i.subject=$3
			  AND o.client_id=$4 AND o.required AND d.verified_at IS NOT NULL
		)`, p.AccountID, policy.Issuer, grant.Subject, policy.ClientID, sso.DomainOf(email)).Scan(&valid)
		return err == nil && valid
	}
	return false
}
