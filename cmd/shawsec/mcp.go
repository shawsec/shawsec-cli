package main

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/shawsec/shawsec-cli/internal/client"
)

// shawsec mcp: a Model Context Protocol server on stdin and stdout, for editors and AI agents (VS Code, Claude,
// Cursor). It acts as the person who ran shawsec login: Teelo AI's read-only look-ups as tools, and ask_teelo.
// Teelo AI only proposes changes: they wait for approval in ShawSec.

var mcpVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

const mcpInstructions = "ShawSec's security data for the signed-in organization: findings, packages, SBOMs, secrets, " +
	"code and infrastructure issues, fixes, Kubernetes workloads and runtime incidents. Use the look-ups for facts; use " +
	"ask_teelo for a worked answer or a fix. Nothing here changes anything: changes Teelo AI proposes wait for a " +
	"person's approval in ShawSec."

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type mcpServer struct {
	api    *client.Client
	appURL string
	tools  []client.Tool // read once, on the first tools/list or call
}

func cmdMCP(args []string) int {
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, "usage: shawsec mcp   (an MCP server on stdin and stdout; sign in first with shawsec login)")
		return 2
	}
	c, creds, err := signedIn()
	if err != nil {
		fmt.Fprintln(os.Stderr, "shawsec mcp:", err)
		return 1
	}
	c.Warnings = os.Stderr
	srv := &mcpServer{api: c, appURL: creds.AppURL}
	if err := srv.serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "shawsec mcp:", err)
		return 1
	}
	return 0
}

// serve answers one JSON-RPC message per line until in ends.
func (s *mcpServer) serve(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	enc := json.NewEncoder(out) // one line each
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if resp := s.handle([]byte(line)); resp != nil {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

// handle answers one message: nil for a notification (no id).
func (s *mcpServer) handle(raw []byte) *rpcResponse {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return &rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "not JSON"}}
	}
	if len(req.ID) == 0 || string(req.ID) == "null" {
		return nil // notifications/initialized, notifications/cancelled, …
	}
	result, rerr := s.dispatch(req)
	resp := &rpcResponse{JSONRPC: "2.0", ID: req.ID}
	if rerr != nil {
		resp.Error = rerr
	} else {
		resp.Result = result
	}
	return resp
}

func (s *mcpServer) dispatch(req rpcRequest) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		v := mcpVersions[0]
		if slices.Contains(mcpVersions, p.ProtocolVersion) {
			v = p.ProtocolVersion
		}
		return map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "shawsec", "title": "ShawSec", "version": version},
			"instructions":    mcpInstructions,
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		tools, err := s.toolList()
		if err != nil {
			return nil, &rpcError{-32603, err.Error()}
		}
		return map[string]any{"tools": tools}, nil
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			return nil, &rpcError{-32602, "tools/call needs a name"}
		}
		text, isErr := s.call(p.Name, p.Arguments)
		return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isErr}, nil
	}
	return nil, &rpcError{-32601, "unknown method " + req.Method}
}

const askTool = "ask_teelo"

func (s *mcpServer) loadTools() error {
	if s.tools != nil {
		return nil
	}
	tools, err := s.api.TeeloTools()
	if err != nil {
		return explain(err)
	}
	s.tools = tools
	return nil
}

func (s *mcpServer) toolList() ([]map[string]any, error) {
	if err := s.loadTools(); err != nil {
		return nil, err
	}
	out := []map[string]any{{
		"name": askTool,
		"description": "Ask Teelo AI, ShawSec's security analyst, about the organization's security: what is exploitable, " +
			"what to fix first, how to fix a finding. It looks things up itself. It may propose changes (a fix pull " +
			"request, an accepted risk); they wait for a person's approval in ShawSec. Give chat to continue a chat.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"question": map[string]any{"type": "string", "description": "The question, at most 2000 characters."},
				"chat":     map[string]any{"type": "string", "description": "The chat id an earlier answer gave, to continue it."},
			},
			"required": []string{"question"},
		},
		"annotations": map[string]any{"readOnlyHint": true, "openWorldHint": false},
	}}
	for _, t := range s.tools {
		schema := t.InputSchema
		if schema == nil {
			schema = map[string]any{"type": "object"}
		}
		out = append(out, map[string]any{"name": t.Name, "description": t.Description, "inputSchema": schema,
			"annotations": map[string]any{"readOnlyHint": true, "openWorldHint": false}})
	}
	return out, nil
}

// call runs a tool: its text, and whether it failed.
func (s *mcpServer) call(name string, args map[string]any) (string, bool) {
	if name == askTool {
		return s.ask(args)
	}
	if err := s.loadTools(); err != nil {
		return err.Error(), true
	}
	if !slices.ContainsFunc(s.tools, func(t client.Tool) bool { return t.Name == name }) {
		return "unknown tool " + name, true
	}
	res, isErr, err := s.api.CallTeeloTool(name, args)
	if err != nil {
		return explain(err).Error(), true
	}
	return res, isErr
}

func (s *mcpServer) ask(args map[string]any) (string, bool) {
	q, _ := args["question"].(string)
	if strings.TrimSpace(q) == "" {
		return "question is required", true
	}
	chat, _ := args["chat"].(string)
	if chat == "" {
		chat = newUUID()
	}
	a, err := s.api.AskTeelo(chat, q)
	if err != nil {
		return explain(err).Error(), true
	}
	var b strings.Builder
	b.WriteString(a.Answer)
	if len(a.Proposed) > 0 {
		b.WriteString("\n\nTeelo AI proposed these changes. Nothing happens until a person approves them in ShawSec:\n")
		for _, p := range a.Proposed {
			b.WriteString("- " + p + "\n")
		}
	}
	fmt.Fprintf(&b, "\n\nchat: %s (give it as chat to continue this chat)", a.Chat)
	if s.appURL != "" {
		fmt.Fprintf(&b, "\nOpen in ShawSec: %s/teelo/%s", s.appURL, a.Chat)
	}
	return b.String(), false
}

// explain turns a sign-in the API refused into what to do.
func explain(err error) error {
	var ae *client.APIError
	if errors.As(err, &ae) && ae.Status == 401 {
		return errors.New("the ShawSec sign-in ended or was revoked: run shawsec login again")
	}
	return err
}

// newUUID is a random (version 4) UUID.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
