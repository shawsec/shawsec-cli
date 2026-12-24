package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/shawsec/shawsec-cli/internal/client"
)

// credentials is what shawsec login keeps (mode 0600, in the user's config folder): the session token for
// shawsec mcp and whoami. CI keeps using SHAWSEC_TOKEN.
type credentials struct {
	APIURL       string    `json:"api_url"`
	AppURL       string    `json:"app_url"`
	Token        string    `json:"token"`
	ExpiresAt    time.Time `json:"expires_at"`
	Person       string    `json:"person"`
	Organization string    `json:"organization"`
}

// credentialsPath is SHAWSEC_CONFIG_DIR/credentials.json, else <user config dir>/shawsec/credentials.json.
func credentialsPath() (string, error) {
	dir := os.Getenv("SHAWSEC_CONFIG_DIR")
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(base, "shawsec")
	}
	return filepath.Join(dir, "credentials.json"), nil
}

func loadCredentials() (*credentials, error) {
	p, err := credentialsPath()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var c credentials
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("%s is not valid: run shawsec login again", p)
	}
	return &c, nil
}

func saveCredentials(c *credentials) error {
	p, err := credentialsPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(c, "", "  ")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// signedIn is a client acting as the person who ran shawsec login: SHAWSEC_TOKEN when it holds such a token
// (an editor's settings), else the saved one. The API address: SHAWSEC_API_URL, else the one it signed in at.
func signedIn() (*client.Client, *credentials, error) {
	creds, err := loadCredentials()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	if creds == nil {
		creds = &credentials{}
	}
	if t := os.Getenv("SHAWSEC_TOKEN"); strings.HasPrefix(t, client.DeviceTokenPrefix) {
		creds.Token = t
	}
	if creds.Token == "" {
		return nil, nil, errors.New("not signed in: run shawsec login")
	}
	if !creds.ExpiresAt.IsZero() && time.Now().After(creds.ExpiresAt) {
		return nil, nil, errors.New("your sign-in ended: run shawsec login again")
	}
	api := os.Getenv("SHAWSEC_API_URL")
	if api == "" {
		api = creds.APIURL
	}
	if api == "" {
		api = defaultAPI
	}
	if err := client.CheckURL(api); err != nil {
		return nil, nil, err
	}
	c := client.New(api, creds.Token)
	return c, creds, nil
}

func apiURL() string {
	if u := os.Getenv("SHAWSEC_API_URL"); u != "" {
		return u
	}
	return defaultAPI
}

func cmdLogin(args []string) int {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	noBrowser := fs.Bool("no-browser", false, "print the address instead of opening it")
	name := fs.String("name", "", `what to call this sign-in in ShawSec (default "shawsec CLI on <this computer>")`)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	api := apiURL()
	if err := client.CheckURL(api); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if *name == "" {
		host, _ := os.Hostname()
		*name = strings.TrimSpace("shawsec CLI on " + host)
	}
	c := client.New(api, "")
	dl, err := c.StartDeviceLogin(*name)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "Your code: %s\n\nApprove it in ShawSec: %s\n", dl.UserCode, dl.VerificationURIComplete)
	if !*noBrowser && openBrowser(dl.VerificationURIComplete) == nil {
		fmt.Fprintln(os.Stderr, "(opened in your browser)")
	}
	fmt.Fprintln(os.Stderr, "\nWaiting for you to approve it…")
	interval := time.Duration(max(dl.Interval, 1)) * time.Second
	deadline := time.Now().Add(time.Duration(dl.ExpiresIn) * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(interval)
		s, err := c.PollDeviceLogin(dl.DeviceCode)
		if waiting, slower := client.WaitingForLogin(err); waiting {
			if slower {
				interval += 5 * time.Second
			}
			continue
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		creds := &credentials{APIURL: api, AppURL: strings.TrimSuffix(dl.VerificationURI, "/device"), Token: s.Token,
			ExpiresAt: s.ExpiresAt, Person: s.Person, Organization: s.Organization}
		if err := saveCredentials(creds); err != nil {
			fmt.Fprintln(os.Stderr, "error: signed in, but the sign-in could not be saved:", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "Signed in as %s (%s) until %s.\n", s.Person, s.Organization, s.ExpiresAt.Local().Format("January 2, 2006"))
		return 0
	}
	fmt.Fprintln(os.Stderr, "error: the code ended before it was approved: run shawsec login again")
	return 1
}

func cmdLogout(args []string) int {
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, "usage: shawsec logout")
		return 2
	}
	c, _, err := signedIn()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Not signed in.")
		return 0
	}
	if err := c.EndCurrentSession(); err != nil {
		var ae *client.APIError
		if !errors.As(err, &ae) || ae.Status != 401 { // 401: it had ended already
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
	}
	if p, err := credentialsPath(); err == nil {
		_ = os.Remove(p)
	}
	fmt.Fprintln(os.Stderr, "Signed out.")
	return 0
}

func cmdWhoami(args []string) int {
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, "usage: shawsec whoami")
		return 2
	}
	c, _, err := signedIn()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	me, err := c.Me()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	who := me.Email
	if me.FullName != "" {
		who = me.FullName + " <" + me.Email + ">"
	}
	org := ""
	if me.Organization != nil {
		org = " in " + me.Organization.Name
	}
	fmt.Printf("%s, %s%s\n", who, me.Role, org)
	return 0
}

// openBrowser opens url in the default browser.
func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	cmd.Stdout, cmd.Stderr = nil, nil
	return cmd.Start()
}
