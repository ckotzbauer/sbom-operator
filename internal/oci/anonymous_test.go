package oci

import (
	"testing"
)

func TestRegistryHost(t *testing.T) {
	cases := map[string]string{
		"gitlab.example.com/group/app:1.0":               "gitlab.example.com",
		"index.docker.io/library/nginx:latest":           "index.docker.io",
		"docker-pullable://gitlab.example.com/group/app": "gitlab.example.com",
		"alpine":                        "docker.io",
		"library/nginx":                 "docker.io",
		"localhost:5000/group/app:1.0":  "localhost:5000",
		"GITLAB.example.com/group/app":  "gitlab.example.com",
		"registry.example.com:5000/app": "registry.example.com:5000",
	}
	for in, want := range cases {
		if got := registryHost(in); got != want {
			t.Errorf("registryHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsAnonymousRegistry(t *testing.T) {
	anon := []string{"gitlab.example.com", "docker.io"}
	if _, ok := isAnonymousRegistry("gitlab.example.com/group/app:1.0", anon); !ok {
		t.Error("expected gitlab host to be anonymous")
	}
	if _, ok := isAnonymousRegistry("alpine", anon); !ok {
		t.Error("expected docker.io shorthand to be anonymous")
	}
	if _, ok := isAnonymousRegistry("library/nginx", anon); !ok {
		t.Error("expected docker.io two-path reference to be anonymous")
	}
	if _, ok := isAnonymousRegistry("index.docker.io/library/nginx:latest", anon); ok {
		t.Error("expected index.docker.io not to match docker.io entry")
	}
	if _, ok := isAnonymousRegistry("gitlab.example.com/group/app:1.0", nil); ok {
		t.Error("expected nil list to be not anonymous")
	}
	if _, ok := isAnonymousRegistry("quay.io/group/app:1.0", anon); ok {
		t.Error("expected quay.io to remain authenticated")
	}
}
