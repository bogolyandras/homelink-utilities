package main

import (
	"errors"
	"fmt"

	"homelink-utilities/config"
	"homelink-utilities/topsort"
)

func orderIdentities(cfg *config.Config) ([]string, error) {
	orderedIdentities, err := topsort.Sort(
		cfg.Identities,
		func(_ string, id config.IdentitiesConfig) []string {
			if id.SignedBy == "" {
				return nil
			}
			return []string{id.SignedBy}
		},
	)
	if err != nil {
		var cycleErr *topsort.CycleError[string]
		var missingErr *topsort.MissingDependencyError[string]
		switch {
		case errors.As(err, &cycleErr):
			return nil, fmt.Errorf("identity configuration has a cycle: %v", cycleErr.Path)
		case errors.As(err, &missingErr):
			return nil, fmt.Errorf("identity %q is signed by unknown identity %q", missingErr.From, missingErr.Missing)
		default:
			return nil, err
		}
	}

	return orderedIdentities, nil
}
