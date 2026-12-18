package iac

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFind(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "infra/main.tf", "provider \"aws\" {\n  access_key = \"AKIAABCDEFGHIJKLMNOP\"\n}\n")
	write(t, dir, "tofu/net.tofu", "resource \"aws_vpc\" \"main\" {}\n")
	write(t, dir, "k8s/api.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
	write(t, dir, "cfn/stack.json", `{"AWSTemplateFormatVersion": "2010-09-09", "Resources": {}}`)
	write(t, dir, "config/app.yaml", "name: not infrastructure\n")
	write(t, dir, "live/prod/terragrunt.hcl", "terraform {\n  source = \"git::x\"\n}\n")
	write(t, dir, ".terraform.lock.hcl", "provider \"x\" {}\n")
	write(t, dir, "charts/api/Chart.yaml", "apiVersion: v2\nname: api\n")
	write(t, dir, "charts/api/values.yaml", "replicaCount: 1\n")
	write(t, dir, "config/values.yaml", "not: a chart\n")
	write(t, dir, "Pulumi.yaml", "name: web\nruntime: yaml\n")
	write(t, dir, "ansible/site.yml", "- hosts: web\n  tasks: []\n")
	write(t, dir, "azure/main.bicep", "param x string\n")
	write(t, dir, "azure/azuredeploy.json", `{"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"}`)
	write(t, dir, "package.json", `{"name": "x"}`)
	write(t, dir, ".terraform/modules/x/main.tf", "resource \"x\" \"y\" {}\n")
	write(t, dir, "tests/fixtures/bad.tf", "resource \"x\" \"y\" {}\n")
	got := Find(dir, []string{"tests/**"}, func(pattern, path string) bool { return strings.HasPrefix(path, "tests/") })
	var paths []string
	for _, f := range got {
		paths = append(paths, f.Path)
	}
	if strings.Join(paths, ",") != "Pulumi.yaml,ansible/site.yml,azure/azuredeploy.json,azure/main.bicep,cfn/stack.json,charts/api/Chart.yaml,charts/api/values.yaml,infra/main.tf,k8s/api.yaml,live/prod/terragrunt.hcl,tofu/net.tofu" {
		t.Fatalf("found %v", paths)
	}
	tf := got[7] // infra/main.tf
	if strings.Contains(tf.Text, "AKIAABCDEFGHIJKLMNOP") || !strings.Contains(tf.Text, "AKIA") {
		t.Fatalf("the access key is not masked: %q", tf.Text)
	}
	if JSON(nil) != nil {
		t.Fatal("no files should send nothing")
	}
}
