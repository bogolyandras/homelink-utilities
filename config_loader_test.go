package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"homelink-utilities/config"
)

func writeTempConfig(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatalf("failed to write temp config: %v", err)
	}
	return path
}

func TestLoadConfig_Success(t *testing.T) {
	path := writeTempConfig(t, `
[identities.root]
common_name = "Root CA"
output_dir = "root"

[identities.leaf]
common_name = "Leaf"
output_dir = "leaf"
signed_by = "root"

[subjects.default]
organization = "Acme"
country = "US"
`)

	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig() unexpected error: %v", err)
	}

	if len(cfg.Identities) != 2 {
		t.Fatalf("expected 2 identities, got %d", len(cfg.Identities))
	}
	if cfg.Identities["root"].CommonName != "Root CA" {
		t.Errorf("unexpected common name: %s", cfg.Identities["root"].CommonName)
	}
}

func TestLoadConfig_MissingFile(t *testing.T) {
	_, err := loadConfig(filepath.Join(t.TempDir(), "missing.toml"))
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestLoadConfig_InvalidTOML(t *testing.T) {
	path := writeTempConfig(t, `not valid toml [[[`)

	_, err := loadConfig(path)
	if err == nil {
		t.Fatal("expected error for invalid TOML, got nil")
	}
}

func TestLoadConfig_ClashingOutputDirs(t *testing.T) {
	path := writeTempConfig(t, `
[identities.a]
common_name = "A"
output_dir = "same"

[identities.b]
common_name = "B"
output_dir = "same"
`)

	_, err := loadConfig(path)
	if err == nil {
		t.Fatal("expected error for clashing output dirs, got nil")
	}
	if !strings.Contains(err.Error(), "same") {
		t.Errorf("expected error to mention clashing dir, got: %v", err)
	}
}

func TestLoadConfig_UnknownSubjectReference(t *testing.T) {
	path := writeTempConfig(t, `
[identities.leaf]
common_name = "Leaf"
output_dir = "leaf"
subject_reference = "engineering"

[subjects.default]
organization = "Acme"
`)

	_, err := loadConfig(path)
	if err == nil {
		t.Fatal("expected error for unknown subject_reference, got nil")
	}
	if !strings.Contains(err.Error(), "engineering") {
		t.Errorf("expected error to mention the unknown subject, got: %v", err)
	}
}

func TestEnsureSubjectReferencesExist(t *testing.T) {
	tests := []struct {
		name    string
		cfg     config.Config
		wantErr bool
	}{
		{
			name: "no reference, no default needed",
			cfg: config.Config{
				Identities: map[string]config.IdentitiesConfig{"a": {}},
			},
			wantErr: false,
		},
		{
			name: "reference to an existing subject",
			cfg: config.Config{
				Subjects:   map[string]config.SubjectConfig{"engineering": {Organization: "Eng"}},
				Identities: map[string]config.IdentitiesConfig{"a": {SubjectReference: "engineering"}},
			},
			wantErr: false,
		},
		{
			name: "reference to a missing subject",
			cfg: config.Config{
				Identities: map[string]config.IdentitiesConfig{"a": {SubjectReference: "engineering"}},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ensureSubjectReferencesExist(&tt.cfg)
			if (err != nil) != tt.wantErr {
				t.Errorf("ensureSubjectReferencesExist() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestResolveSubject(t *testing.T) {
	cfg := &config.Config{
		Subjects: map[string]config.SubjectConfig{
			"default":     {Organization: "Homelink"},
			"engineering": {Organization: "Homelink Eng"},
		},
	}

	t.Run("empty reference falls back to default", func(t *testing.T) {
		got := resolveSubject(cfg, config.IdentitiesConfig{})
		if got.Organization != "Homelink" {
			t.Errorf("expected default subject, got %+v", got)
		}
	})

	t.Run("explicit reference is honored", func(t *testing.T) {
		got := resolveSubject(cfg, config.IdentitiesConfig{SubjectReference: "engineering"})
		if got.Organization != "Homelink Eng" {
			t.Errorf("expected engineering subject, got %+v", got)
		}
	})

	t.Run("missing default yields the zero value", func(t *testing.T) {
		got := resolveSubject(&config.Config{}, config.IdentitiesConfig{})
		if got != (config.SubjectConfig{}) {
			t.Errorf("expected zero-value subject, got %+v", got)
		}
	})
}

func TestEnsureNoClashWithOutputDirectories(t *testing.T) {
	tests := []struct {
		name    string
		cfg     config.Config
		wantErr bool
	}{
		{
			name: "no clash",
			cfg: config.Config{
				Identities: map[string]config.IdentitiesConfig{
					"a": {OutputDir: "dir-a"},
					"b": {OutputDir: "dir-b"},
				},
			},
			wantErr: false,
		},
		{
			name: "clash",
			cfg: config.Config{
				Identities: map[string]config.IdentitiesConfig{
					"a": {OutputDir: "dir"},
					"b": {OutputDir: "dir"},
				},
			},
			wantErr: true,
		},
		{
			name: "empty output dir",
			cfg: config.Config{
				Identities: map[string]config.IdentitiesConfig{
					"a": {OutputDir: ""},
				},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ensureNoClashWithOutputDirectories(&tt.cfg)
			if (err != nil) != tt.wantErr {
				t.Errorf("ensureNoClashWithOutputDirectories() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
