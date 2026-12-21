package client

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckURL(t *testing.T) {
	ok := []string{"https://api.shawsec.com", "http://localhost:5000", "http://127.0.0.1:5000/", "http://[::1]:8000"}
	for _, u := range ok {
		if err := CheckURL(u); err != nil {
			t.Errorf("%s: unexpected error %v", u, err)
		}
	}
	bad := []string{"http://api.shawsec.com", "ftp://x", "api.shawsec.com", "", "https://user:pw@api.shawsec.com"}
	for _, u := range bad {
		err := CheckURL(u)
		if err == nil {
			t.Errorf("%s: expected an error", u)
		} else if strings.Contains(err.Error(), "pw") {
			t.Errorf("%s: error echoes the password: %v", u, err)
		}
	}
}

// A redirect from https to http must not be followed: it would send the bearer token in clear text.
func TestNoHTTPSDowngradeRedirect(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("token reached the plain-http server")
		}
	}))
	defer plain.Close()
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/api/v1/ci-policy", http.StatusFound)
	}))
	defer tls.Close()
	c := New(tls.URL, "secret-token")
	c.HTTP.Transport = tls.Client().Transport
	_, err := c.Policy(Ref{Project: "p"})
	if err == nil || !strings.Contains(err.Error(), "refusing a redirect") {
		t.Fatalf("expected the downgrade to be refused, got %v", err)
	}
	if strings.Contains(err.Error(), "secret-token") {
		t.Fatal("error message contains the token")
	}
}
