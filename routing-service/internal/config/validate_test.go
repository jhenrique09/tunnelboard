package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConformanceCorpus(t *testing.T) {
	for _, accepted := range corpusFiles(t, "accepted") {
		t.Run("accept/"+filepath.Base(accepted), func(t *testing.T) {
			raw, err := os.ReadFile(accepted)
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := Validate(raw)
			if err != nil {
				t.Fatalf("fixture rejected: %v", err)
			}
			if len(metadata.SHA256) != 64 || metadata.ResolverAddress == "" || metadata.Controller == "" {
				t.Fatalf("incomplete metadata: %#v", metadata)
			}
		})
	}
	for _, rejected := range corpusFiles(t, "rejected") {
		t.Run("reject/"+filepath.Base(rejected), func(t *testing.T) {
			raw, err := os.ReadFile(rejected)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Validate(raw); err == nil {
				t.Fatal("fixture was accepted")
			}
		})
	}
}

func corpusFiles(t *testing.T, kind string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "conformance", kind, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("could not load %s corpus: %v", kind, err)
	}
	return files
}

func TestValidationRejectsTrailingJSON(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-base.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(append(raw, []byte(` {}`)...)); err == nil {
		t.Fatal("trailing JSON was accepted")
	}
}

func TestValidationReturnsStableErrorCode(t *testing.T) {
	_, err := Validate([]byte(`{"unexpected":true}`))
	validation, ok := err.(*ValidationError)
	if !ok || validation.Code != "invalid_config" || !strings.Contains(validation.Message, "unsupported fields") {
		t.Fatalf("unexpected error: %#v", err)
	}
}
