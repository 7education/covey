package sso

import (
	"encoding/json"
	"strings"
	"testing"
)

const samplePolicy = `{"issuer":"https://id.example.org","client_id":"test","domains":["example.org","example.net"],"groups":["/read","/write","/lead"],"local_only":["support@example.org"]}`

func TestLoginPolicy(t *testing.T) {
	p, err := ParseLoginPolicy(samplePolicy)
	if err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	for _, domain := range p.Domains {
		for _, group := range p.Groups {
			raw, _ := json.Marshal([]string{"/other", group})
			if p.allow(claims{Email: "Test@" + domain, EmailVerified: &yes, Groups: raw}) != nil {
				t.Fatal(domain, group)
			}
		}
	}
	for _, test := range []struct {
		email    string
		verified *bool
		groups   string
	}{
		{"user@example.org", nil, `["/read"]`},
		{"user@example.org", &no, `["/read"]`},
		{"", &yes, `["/read"]`},
		{"user@sub.example.net", &yes, `["/read"]`},
		{"user@example.net.evil", &yes, `["/read"]`},
		{"SuPport@example.org", &yes, `["/read"]`},
		{"user@example.org", &yes, `["/other/read"]`},
		{"user@example.org", &yes, `"/read"`},
		{"user@example.org", &yes, `[]`},
		{"user@example.org", &yes, `null`},
		{"user@example.org", &yes, ""},
	} {
		if p.allow(claims{PreferredUsername: "user@example.org", Email: test.email, EmailVerified: test.verified, Groups: json.RawMessage(test.groups)}) == nil {
			t.Errorf("accepted %+v", test)
		}
	}
	if p.accountAllowed("a", "a", true) || p.accountAllowed("b", "a", false) || !p.accountAllowed("A", "a", false) {
		t.Fatal("account guard")
	}
	if p.provider(Config{Issuer: p.Issuer, ClientID: p.ClientID}) != nil || p.provider(Config{Issuer: p.Issuer, ClientID: "wrong"}) == nil || p.provider(Config{Issuer: "https://other.example.org", ClientID: p.ClientID}) == nil {
		t.Fatal("provider guard")
	}
}
func TestLoginPolicyConfiguration(t *testing.T) {
	for _, raw := range []string{"null", "{}", samplePolicy + "{}", strings.Replace(samplePolicy, "groups", "group", 1), strings.Replace(samplePolicy, "/lead", "*", 1), strings.Replace(samplePolicy, "https:", "http:", 1)} {
		if _, err := ParseLoginPolicy(raw); err == nil {
			t.Error("accepted invalid policy")
		}
	}
	p, err := ParseLoginPolicy("")
	if err != nil || p != nil || p.allow(claims{}) != nil || p.provider(Config{}) != nil || !p.accountAllowed("a", "b", true) {
		t.Fatal("default changed")
	}
}
