package main

import (
	"strings"
	"testing"

	"homelink-utilities/config"
)

func TestOrderIdentities_Success(t *testing.T) {
	tests := []struct {
		name       string
		identities map[string]config.IdentitiesConfig
	}{
		{
			name: "root intermediate leaf",
			identities: map[string]config.IdentitiesConfig{
				"root":         {},
				"intermediate": {SignedBy: "root"},
				"leaf":         {SignedBy: "intermediate"},
			},
		},
		{
			name: "leaf intermediate root",
			identities: map[string]config.IdentitiesConfig{
				"leaf":         {SignedBy: "intermediate"},
				"intermediate": {SignedBy: "root"},
				"root":         {},
			},
		},
		{
			name: "intermediate leaf root",
			identities: map[string]config.IdentitiesConfig{
				"intermediate": {SignedBy: "root"},
				"leaf":         {SignedBy: "intermediate"},
				"root":         {},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{
				Identities: tt.identities,
			}

			order, err := orderIdentities(cfg)
			if err != nil {
				t.Fatalf("orderIdentities() unexpected error: %v", err)
			}

			pos := make(map[string]int, len(order))
			for i, k := range order {
				pos[k] = i
			}

			if pos["root"] > pos["intermediate"] {
				t.Errorf("expected root before intermediate, got order %v", order)
			}
			if pos["intermediate"] > pos["leaf"] {
				t.Errorf("expected intermediate before leaf, got order %v", order)
			}
		})
	}
}

func TestOrderIdentities_Cycle(t *testing.T) {
	cfg := &config.Config{
		Identities: map[string]config.IdentitiesConfig{
			"a": {SignedBy: "b"},
			"b": {SignedBy: "a"},
		},
	}

	_, err := orderIdentities(cfg)
	if err == nil {
		t.Fatal("expected cycle error, got nil")
	}
	if !strings.Contains(err.Error(), "cycle") {
		t.Errorf("expected error to mention cycle, got: %v", err)
	}
}

func TestOrderIdentities_MissingDependency(t *testing.T) {
	cfg := &config.Config{
		Identities: map[string]config.IdentitiesConfig{
			"leaf": {SignedBy: "unknown"},
		},
	}

	_, err := orderIdentities(cfg)
	if err == nil {
		t.Fatal("expected missing dependency error, got nil")
	}
	if !strings.Contains(err.Error(), "unknown") {
		t.Errorf("expected error to mention unknown identity, got: %v", err)
	}
}
