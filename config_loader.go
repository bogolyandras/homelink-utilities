package main

import (
	"fmt"
	"os"

	"homelink-utilities/config"

	"github.com/pelletier/go-toml/v2"
)

const configFile = "config.toml"

func readConfig() (*config.Config, error) {
	return loadConfig(configFile)
}

func loadConfig(path string) (*config.Config, error) {
	configFileBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config %s: %w", path, err)
	}

	var cfg config.Config
	if err := toml.Unmarshal(configFileBytes, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config %s: %w", path, err)
	}

	if err := ensureNoClashWithOutputDirectories(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}

	if err := ensureSubjectReferencesExist(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}

	return &cfg, nil
}

func ensureNoClashWithOutputDirectories(c *config.Config) error {
	outputDirs := make(map[string]string, len(c.Identities))

	for key, identity := range c.Identities {
		if identity.OutputDir == "" {
			return fmt.Errorf("identity %q has an empty output_dir", key)
		}

		if owner, clash := outputDirs[identity.OutputDir]; clash {
			return fmt.Errorf("identities %q and %q both use output_dir %q", owner, key, identity.OutputDir)
		}
		outputDirs[identity.OutputDir] = key
	}

	return nil
}

// ensureSubjectReferencesExist checks that every identity's explicit
// subject_reference names a [subjects.<name>] entry that actually exists.
// The implicit "default" fallback (used when subject_reference is empty) is
// not checked here — a missing "default" is tolerated elsewhere, since it
// just yields an empty Subject rather than an error.
func ensureSubjectReferencesExist(c *config.Config) error {
	for key, identity := range c.Identities {
		if identity.SubjectReference == "" {
			continue
		}
		if _, ok := c.Subjects[identity.SubjectReference]; !ok {
			return fmt.Errorf("identity %q references unknown subject %q", key, identity.SubjectReference)
		}
	}

	return nil
}

// resolveSubject returns the SubjectConfig identity should use: the one
// named by its subject_reference, or "default" if that's empty.
func resolveSubject(cfg *config.Config, identity config.IdentitiesConfig) config.SubjectConfig {
	subjectName := identity.SubjectReference
	if subjectName == "" {
		subjectName = "default"
	}
	return cfg.Subjects[subjectName]
}
