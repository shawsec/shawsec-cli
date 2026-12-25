package client

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"
)

// DeviceTokenPrefix starts a sign-in's token (shawsec login), as shs_ starts an API key.
const DeviceTokenPrefix = "shsd_"

// DeviceLogin is a sign-in waiting for its person: they open VerificationURIComplete and approve UserCode there.
type DeviceLogin struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// DeviceSession is an approved sign-in: Token acts as Person in Organization until ExpiresAt, or until ended.
type DeviceSession struct {
	Token        string    `json:"token"`
	ExpiresAt    time.Time `json:"expires_at"`
	Person       string    `json:"person"`
	Organization string    `json:"organization"`
}

// StartDeviceLogin asks for a sign-in code; name says what signs in ("shawsec CLI on build-01").
func (c *Client) StartDeviceLogin(name string) (*DeviceLogin, error) {
	b, _ := json.Marshal(map[string]string{"client": name})
	raw, err := c.send(http.MethodPost, apiPrefix+"/device-logins", b, "")
	if err != nil {
		return nil, err
	}
	var out DeviceLogin
	return &out, json.Unmarshal(raw, &out)
}

// Pending reasons PollDeviceLogin's *APIError carries while the sign-in is not approved yet.
const (
	LoginPending  = "authorization_pending"
	LoginSlowDown = "slow_down"
)

// PollDeviceLogin is the session once the person approved the code; until then an *APIError whose Reason is
// LoginPending or LoginSlowDown (ask again), access_denied or expired_token (give up).
func (c *Client) PollDeviceLogin(deviceCode string) (*DeviceSession, error) {
	b, _ := json.Marshal(map[string]string{"device_code": deviceCode})
	raw, err := c.send(http.MethodPost, apiPrefix+"/device-logins/token", b, "")
	if err != nil {
		return nil, err
	}
	var out DeviceSession
	return &out, json.Unmarshal(raw, &out)
}

// WaitingForLogin says whether err only means "not approved yet".
func WaitingForLogin(err error) (waiting, slower bool) {
	var ae *APIError
	if !errors.As(err, &ae) {
		return false, false
	}
	return ae.Reason == LoginPending || ae.Reason == LoginSlowDown, ae.Reason == LoginSlowDown
}

// Session is one of the person's CLI sign-ins.
type Session struct {
	ID      string `json:"id"`
	Client  string `json:"client"`
	Current bool   `json:"current"`
}

// EndCurrentSession signs this token out: it stops working at once.
func (c *Client) EndCurrentSession() error {
	var list struct {
		Items []Session `json:"items"`
	}
	if err := c.getJSON(apiPrefix+"/device-sessions", nil, &list); err != nil {
		return err
	}
	for _, s := range list.Items {
		if s.Current {
			_, err := c.send(http.MethodDelete, apiPrefix+"/device-sessions/"+url.PathEscape(s.ID), nil, "")
			return err
		}
	}
	return nil
}

// Me is who the token acts as.
type Me struct {
	Email        string `json:"email"`
	FullName     string `json:"full_name"`
	Role         string `json:"role"`
	Organization *struct {
		Name string `json:"name"`
	} `json:"organization"`
}

func (c *Client) Me() (*Me, error) {
	var out Me
	return &out, c.getJSON(apiPrefix+"/me", nil, &out)
}

// Tool is one of Teelo AI's read-only look-ups.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
}

func (c *Client) TeeloTools() ([]Tool, error) {
	var out struct {
		Items []Tool `json:"items"`
	}
	return out.Items, c.getJSON(apiPrefix+"/teelo-tools", nil, &out)
}

// CallTeeloTool runs a look-up: its result, and whether the call was wrong (the result says why).
func (c *Client) CallTeeloTool(name string, args map[string]any) (string, bool, error) {
	b, _ := json.Marshal(map[string]any{"arguments": args})
	raw, err := c.send(http.MethodPost, apiPrefix+"/teelo-tools/"+url.PathEscape(name)+"/calls", b, "")
	if err != nil {
		return "", false, err
	}
	var out struct {
		Result  string `json:"result"`
		IsError bool   `json:"is_error"`
	}
	return out.Result, out.IsError, json.Unmarshal(raw, &out)
}

// Answer is Teelo AI's answer to the last question of a chat.
type Answer struct {
	Chat     string
	Answer   string
	Proposed []string // the changes it proposed, waiting for approval in ShawSec
}

// AskTeelo asks in the chat chat (a new id starts one) and waits for the answer.
func (c *Client) AskTeelo(chat, question string) (*Answer, error) {
	b, _ := json.Marshal(map[string]string{"chat": chat, "question": question})
	raw, err := c.send(http.MethodPost, apiPrefix+"/conversations", b, "")
	if err != nil {
		return nil, err
	}
	var conv struct {
		ID       string `json:"id"`
		Messages []struct {
			Answer  string `json:"answer"`
			Actions []struct {
				Title  string `json:"title"`
				Status string `json:"status"`
			} `json:"actions"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &conv); err != nil {
		return nil, err
	}
	out := &Answer{Chat: conv.ID}
	if n := len(conv.Messages); n > 0 {
		last := conv.Messages[n-1]
		out.Answer = last.Answer
		for _, a := range last.Actions {
			if a.Status == "proposed" {
				out.Proposed = append(out.Proposed, a.Title)
			}
		}
	}
	return out, nil
}
