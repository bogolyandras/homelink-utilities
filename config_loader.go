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
