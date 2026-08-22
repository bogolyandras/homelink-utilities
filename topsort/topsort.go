// Package topsort implements a DFS-based topological sort, capable of
// detecting circular dependencies.
package topsort

import (
	"fmt"
	"strings"
)

// CycleError is returned when a cycle is detected during sorting.
// Path contains the nodes involved in the cycle, in traversal order,
// with the repeated node appearing at both ends (e.g. A -> B -> C -> A).
type CycleError[K comparable] struct {
	Path []K
}

func (e *CycleError[K]) Error() string {
	parts := make([]string, len(e.Path))
	for i, k := range e.Path {
		parts[i] = fmt.Sprintf("%v", k)
	}
	return "circular dependency detected: " + strings.Join(parts, " -> ")
}

// MissingDependencyError is returned when a node depends on a key
// that is not present in the input set.
type MissingDependencyError[K comparable] struct {
	From    K
	Missing K
}

func (e *MissingDependencyError[K]) Error() string {
	return fmt.Sprintf("node %v depends on unknown node %v", e.From, e.Missing)
}

type mark uint8

const (
	unvisited mark = iota
	visiting
	visited
)

// Sort returns the keys of `nodes` in dependency order: for every node N,
// all of its dependencies (as returned by depsOf) appear before N in the result.
//
// K is the key type (must be comparable). V is the node value type.
// depsOf must return the keys that the given node depends on.
//
// If a cycle is present, Sort returns a *CycleError[K].
// If a node depends on a key not present in `nodes`, Sort returns a
// *MissingDependencyError[K].
func Sort[K comparable, V any](
	nodes map[K]V,
	depsOf func(key K, value V) []K,
) ([]K, error) {
	marks := make(map[K]mark, len(nodes))
	order := make([]K, 0, len(nodes))

	var visit func(key K, stack []K) error
	visit = func(key K, stack []K) error {
		switch marks[key] {
		case visited:
			return nil
		case visiting:
			// Build the cycle path: from the first occurrence of `key` in stack, to the end, plus `key` again.
			cycle := []K{}
			for i, s := range stack {
				if s == key {
					cycle = append(cycle, stack[i:]...)
					break
				}
			}
			cycle = append(cycle, key)
			return &CycleError[K]{Path: cycle}
		}

		value, ok := nodes[key]
		if !ok {
			// Should only happen when called recursively for a missing dep;
			// top-level iteration only visits existing keys.
			return &MissingDependencyError[K]{From: stack[len(stack)-1], Missing: key}
		}

		marks[key] = visiting
		stack = append(stack, key)
		for _, dep := range depsOf(key, value) {
			if _, exists := nodes[dep]; !exists {
				return &MissingDependencyError[K]{From: key, Missing: dep}
			}
			if err := visit(dep, stack); err != nil {
				return err
			}
		}
		marks[key] = visited
		order = append(order, key)
		return nil
	}

	for key := range nodes {
		if err := visit(key, nil); err != nil {
			return nil, err
		}
	}
	return order, nil
}
