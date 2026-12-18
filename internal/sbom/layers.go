package sbom

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Layer is one container image layer, oldest first, as sent to ShawSec in the SBOM metadata
// property shawsec:image:layers. Syft already tags each component with the layer it was found in.
type Layer struct {
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	CreatedBy string `json:"created_by"`
	Base      bool   `json:"base,omitempty"` // inherited from the FROM image
}

// imageLayers reads the layers and their build steps from syft's JSON output. ownSteps is how many
// of the last history entries this build added (0: unknown, so no layer is marked as base).
func imageLayers(syftJSON []byte, ownSteps int) ([]Layer, error) {
	var doc struct {
		Source struct {
			Type     string `json:"type"`
			Metadata struct {
				Layers []struct {
					Digest string `json:"digest"`
					Size   int64  `json:"size"`
				} `json:"layers"`
				Config string `json:"config"` // base64 image config
			} `json:"metadata"`
		} `json:"source"`
	}
	if err := json.Unmarshal(syftJSON, &doc); err != nil {
		return nil, err
	}
	if doc.Source.Type != "image" || len(doc.Source.Metadata.Layers) == 0 {
		return nil, nil
	}
	var steps []string
	baseLayers := 0
	if raw, err := base64.StdEncoding.DecodeString(doc.Source.Metadata.Config); err == nil {
		var cfg struct {
			History []struct {
				CreatedBy  string `json:"created_by"`
				EmptyLayer bool   `json:"empty_layer"`
			} `json:"history"`
		}
		if json.Unmarshal(raw, &cfg) == nil {
			inherited := len(cfg.History) - ownSteps
			for i, h := range cfg.History {
				if !h.EmptyLayer {
					steps = append(steps, cleanStep(h.CreatedBy))
					if ownSteps > 0 && i < inherited {
						baseLayers++
					}
				}
			}
		}
	}
	layers := make([]Layer, len(doc.Source.Metadata.Layers))
	for i, l := range doc.Source.Metadata.Layers {
		layers[i] = Layer{Digest: l.Digest, Size: l.Size, Base: i < baseLayers}
		if len(steps) == len(layers) { // history and layers only line up when every step is accounted for
			layers[i].CreatedBy = steps[i]
		}
	}
	return layers, nil
}

// cleanStep turns a history entry into the Dockerfile line a person wrote.
func cleanStep(s string) string {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "# buildkit"))
	s = strings.Replace(s, "/bin/sh -c #(nop) ", "", 1) // classic builder, non-RUN steps
	if strings.HasPrefix(s, "/bin/sh -c ") {            // classic builder RUN
		s = "RUN " + strings.TrimPrefix(s, "/bin/sh -c ")
	}
	s = strings.Replace(s, "RUN /bin/sh -c ", "RUN ", 1)
	s = strings.Join(strings.Fields(s), " ")
	s = redactStep(s)
	if len(s) > 1000 {
		s = s[:1000]
	}
	return s
}

// addLayers records the image layers in the CycloneDX SBOM's metadata.
func addLayers(cdxPath string, layers []Layer) error {
	value, _ := json.Marshal(layers)
	return addMetaProperty(cdxPath, "shawsec:image:layers", string(value))
}

// addMetaProperty adds (or replaces) a property in the CycloneDX SBOM's metadata.
func addMetaProperty(cdxPath, name, value string) error {
	raw, err := os.ReadFile(cdxPath)
	if err != nil {
		return err
	}
	var bom map[string]any
	if err := json.Unmarshal(raw, &bom); err != nil {
		return err
	}
	meta, _ := bom["metadata"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
	}
	props, _ := meta["properties"].([]any)
	kept := props[:0]
	for _, p := range props {
		if m, ok := p.(map[string]any); ok && m["name"] == name {
			continue
		}
		kept = append(kept, p)
	}
	meta["properties"] = append(kept, map[string]any{"name": name, "value": value})
	bom["metadata"] = meta
	out, err := json.Marshal(bom)
	if err != nil {
		return err
	}
	return os.WriteFile(cdxPath, out, 0o644)
}

// OwnSteps counts the instructions of the Dockerfile's final stage, following stage names
// ("FROM build AS app" ... "FROM app"), so 0 means unknown. Each instruction adds one entry to the
// image history: the last OwnSteps entries are this build's, everything before came from the base.
func OwnSteps(dockerfile string) int {
	raw, err := os.ReadFile(dockerfile)
	if err != nil {
		return 0
	}
	stageSteps := map[string]int{}
	steps, current := 0, ""
	var line strings.Builder
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		t := strings.TrimSpace(sc.Text())
		if line.Len() == 0 && (t == "" || strings.HasPrefix(t, "#")) {
			continue
		}
		if strings.HasSuffix(t, "\\") { // continued on the next line
			line.WriteString(strings.TrimSuffix(t, "\\") + " ")
			continue
		}
		line.WriteString(t)
		fields := strings.Fields(line.String())
		line.Reset()
		if len(fields) == 0 {
			continue
		}
		if !strings.EqualFold(fields[0], "FROM") {
			steps++
			continue
		}
		if current != "" {
			stageSteps[current] = steps
		}
		args := fields[1:]
		for len(args) > 0 && strings.HasPrefix(args[0], "--") { // --platform=...
			args = args[1:]
		}
		steps, current = 0, ""
		if len(args) > 0 {
			steps = stageSteps[strings.ToLower(args[0])] // built on an earlier stage: its steps are ours too
		}
		if len(args) >= 3 && strings.EqualFold(args[1], "AS") {
			current = strings.ToLower(args[2])
		}
	}
	return steps
}

func layerNote(layers []Layer) string {
	base := 0
	for _, l := range layers {
		if l.Base {
			base++
		}
	}
	if base == 0 {
		return fmt.Sprintf("recorded %d image layers", len(layers))
	}
	return fmt.Sprintf("recorded %d image layers (%d from the base image)", len(layers), base)
}

// dropFiles removes the per-file entries syft adds when file metadata is collected (needed to find
// wheel files): they are not software components and would bury the real ones.
func dropFiles(cdxPath string) error {
	raw, err := os.ReadFile(cdxPath)
	if err != nil {
		return err
	}
	var bom map[string]any
	if err := json.Unmarshal(raw, &bom); err != nil {
		return err
	}
	comps, _ := bom["components"].([]any)
	kept := comps[:0]
	for _, c := range comps {
		if m, ok := c.(map[string]any); ok && m["type"] == "file" {
			continue
		}
		kept = append(kept, c)
	}
	if len(kept) == len(comps) {
		return nil
	}
	bom["components"] = kept
	out, err := json.Marshal(bom)
	if err != nil {
		return err
	}
	return os.WriteFile(cdxPath, out, 0o644)
}

// Build arguments appear in the image history of each RUN step as "|N KEY=value ..." (classic builder and
// BuildKit both record them), and ENV/ARG steps carry their values. Their values can be credentials
// (--build-arg NPM_TOKEN=...), so only the names are sent.
var (
	runArgs      = regexp.MustCompile(`^(RUN )?\|(\d+) `)
	secretName   = `(?i)\b([A-Z0-9_.-]*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH|CREDENTIAL)[A-Z0-9_.-]*)`
	secretAssign = regexp.MustCompile(secretName + `(=)("[^"]*"|'[^']*'|\S+)`)             // NAME=value, anywhere
	secretEnvOld = regexp.MustCompile(`^(?i)(ENV|ARG)\s+` + secretName[4:] + `(\s+)(.+)$`) // legacy "ENV NAME value"
)

func redactStep(s string) string {
	if m := runArgs.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[2])
		fields := strings.Fields(s[len(m[0]):])
		var names []string
		for i := 0; i < n && i < len(fields); i++ {
			name, _, _ := strings.Cut(fields[i], "=")
			names = append(names, name+"=***")
		}
		rest := fields[min(n, len(fields)):]
		if len(rest) >= 2 && rest[0] == "/bin/sh" && rest[1] == "-c" {
			rest = rest[2:]
		}
		s = "RUN " + strings.Join(append(names, rest...), " ")
		s = strings.TrimSpace(s)
	}
	s = secretAssign.ReplaceAllString(s, "$1$2***")
	if m := secretEnvOld.FindStringSubmatch(s); m != nil && !strings.Contains(m[2], "=") {
		s = m[1] + " " + m[2] + " ***"
	}
	return s
}
