package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shawsec/shawsec-cli/internal/client"
)

// fakeAPI is the part of the API shawsec login and shawsec mcp use.
func fakeAPI(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var polls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/device-logins", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("a sign-in starts without a token")
		}
		_, _ = io.WriteString(w, `{"device_code":"dc","user_code":"BCDF-GHJK","verification_uri":"https://app.example/device",
			"verification_uri_complete":"https://app.example/device?code=BCDF-GHJK","expires_in":60,"interval":1}`)
	})
	mux.HandleFunc("POST /api/v1/device-logins/token", func(w http.ResponseWriter, r *http.Request) {
		if polls.Add(1) == 1 {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"detail":"Waiting","reason":"authorization_pending"}`)
			return
		}
		_, _ = io.WriteString(w, `{"token":"shsd_session","expires_at":"2099-01-01T00:00:00Z","person":"Ada","organization":"Acme"}`)
	})
	authed := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer shsd_session" {
				w.WriteHeader(401)
				_, _ = io.WriteString(w, `{"detail":"Sign in with shawsec login."}`)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /api/v1/teelo-tools", authed(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"items":[{"name":"search_findings","description":"Find findings.",
			"input_schema":{"type":"object","properties":{"q":{"type":"string"}}}}]}`)
	}))
	mux.HandleFunc("POST /api/v1/teelo-tools/{name}/calls", authed(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Arguments map[string]any `json:"arguments"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		_ = json.NewEncoder(w).Encode(map[string]any{"result": r.PathValue("name") + " " + in.Arguments["q"].(string), "is_error": false})
	}))
	mux.HandleFunc("POST /api/v1/conversations", authed(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Chat, Question string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": in.Chat, "messages": []map[string]any{
			{"answer": "old", "actions": []any{}},
			{"answer": "Fix log4j first.", "actions": []map[string]any{{"title": "Open a fix pull request", "status": "proposed"},
				{"title": "Done before", "status": "done"}}},
		}})
	}))
	mux.HandleFunc("GET /api/v1/device-sessions", authed(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"items":[{"id":"other","client":"x","current":false},{"id":"mine","client":"y","current":true}]}`)
	}))
	mux.HandleFunc("DELETE /api/v1/device-sessions/{id}", authed(func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != "mine" {
			t.Errorf("logout ended %s", r.PathValue("id"))
		}
		w.WriteHeader(204)
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &polls
}

func TestLoginKeepsTheSessionPrivately(t *testing.T) {
	srv, polls := fakeAPI(t)
	dir := t.TempDir()
	t.Setenv("SHAWSEC_CONFIG_DIR", dir)
	t.Setenv("SHAWSEC_API_URL", srv.URL)
	t.Setenv("SHAWSEC_TOKEN", "")
	if code := run([]string{"login", "--no-browser"}); code != 0 {
		t.Fatal("login:", code)
	}
	if polls.Load() != 2 {
		t.Errorf("asked %d times", polls.Load())
	}
	fi, err := os.Stat(filepath.Join(dir, "credentials.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi, err)
	}
	creds, err := loadCredentials()
	if err != nil || creds.Token != "shsd_session" || creds.AppURL != "https://app.example" || creds.APIURL != srv.URL {
		t.Fatalf("%+v %v", creds, err)
	}
	if code := run([]string{"logout"}); code != 0 {
		t.Fatal("logout:", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "credentials.json")); !os.IsNotExist(err) {
		t.Error("the sign-in is still saved")
	}
}

func rpc(t *testing.T, s *mcpServer, msg string) map[string]any {
	t.Helper()
	resp := s.handle([]byte(msg))
	if resp == nil {
		return nil
	}
	raw, _ := json.Marshal(resp)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

func TestMCPServer(t *testing.T) {
	srv, _ := fakeAPI(t)
	s := &mcpServer{api: client.New(srv.URL, "shsd_session"), appURL: "https://app.example"}

	init := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if v := init["result"].(map[string]any)["protocolVersion"]; v != "2025-03-26" {
		t.Errorf("version %v", v)
	}
	if v := rpc(t, s, `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)["result"].(map[string]any)["protocolVersion"]; v != mcpVersions[0] {
		t.Errorf("an unknown version gets %v", v)
	}
	if rpc(t, s, `{"jsonrpc":"2.0","method":"notifications/initialized"}`) != nil {
		t.Error("a notification was answered")
	}

	tools := rpc(t, s, `{"jsonrpc":"2.0","id":"a","method":"tools/list"}`)["result"].(map[string]any)["tools"].([]any)
	var names []string
	for _, x := range tools {
		names = append(names, x.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "ask_teelo,search_findings" {
		t.Errorf("tools %v", names)
	}

	text := func(m map[string]any) (string, bool) {
		r := m["result"].(map[string]any)
		return r["content"].([]any)[0].(map[string]any)["text"].(string), r["isError"].(bool)
	}
	if got, isErr := text(rpc(t, s, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_findings","arguments":{"q":"log4j"}}}`)); got != "search_findings log4j" || isErr {
		t.Errorf("call: %q %v", got, isErr)
	}
	if _, isErr := text(rpc(t, s, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"delete_everything","arguments":{}}}`)); !isErr {
		t.Error("an unknown tool ran")
	}
	got, isErr := text(rpc(t, s, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ask_teelo","arguments":{"question":"What first?","chat":"c-1"}}}`))
	if isErr || !strings.HasPrefix(got, "Fix log4j first.") || !strings.Contains(got, "- Open a fix pull request\n") ||
		strings.Contains(got, "Done before") || !strings.Contains(got, "https://app.example/teelo/c-1") {
		t.Errorf("ask: %q", got)
	}
	if e := rpc(t, s, `{"jsonrpc":"2.0","id":6,"method":"resources/list"}`)["error"].(map[string]any); e["code"].(float64) != -32601 {
		t.Errorf("unknown method: %v", e)
	}

	// a revoked sign-in says what to do
	s = &mcpServer{api: client.New(srv.URL, "shsd_revoked")}
	if got, isErr := text(rpc(t, s, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"ask_teelo","arguments":{"question":"Hi"}}}`)); !isErr || !strings.Contains(got, "shawsec login") {
		t.Errorf("revoked: %q", got)
	}
}

func TestNewUUID(t *testing.T) {
	u := newUUID()
	if len(u) != 36 || u[14] != '4' || u == newUUID() {
		t.Error(u)
	}
}
