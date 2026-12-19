package config

import (
	"fmt"
)

// policyNode is one node of the access structure a creation rule describes in
// shamir_policy. Exactly one of group, all, any and of says what the node is:
// group makes it a leaf, holding the master keys that recover a single share
// of the data key, and the others make it a gate over further nodes. A gate
// written as of also needs at_least, the number of its nodes that have to be
// recovered.
//
// It is the configuration counterpart of shamir.Policy, and generalizes
// key_groups together with shamir_threshold, which can only express one
// threshold over a flat list of key groups.
type policyNode struct {
	Group   *keyGroup    `yaml:"group"`
	All     []policyNode `yaml:"all"`
	Any     []policyNode `yaml:"any"`
	AtLeast int          `yaml:"at_least"`
	Of      []policyNode `yaml:"of"`
}

// children returns the nodes of a gate, and nothing for a leaf.
func (n policyNode) children() []policyNode {
	switch {
	case n.All != nil:
		return n.All
	case n.Any != nil:
		return n.Any
	default:
		return n.Of
	}
}

// validate reports whether the node, and every node below it, describes
// exactly one leaf or gate.
func (n policyNode) validate() error {
	kinds := 0
	for _, set := range []bool{n.Group != nil, n.All != nil, n.Any != nil, n.Of != nil} {
		if set {
			kinds++
		}
	}
	if kinds == 0 {
		return fmt.Errorf("a node must set one of group, all, any or of")
	}
	if kinds > 1 {
		return fmt.Errorf("a node must set only one of group, all, any or of")
	}
	if n.AtLeast != 0 && n.Of == nil {
		return fmt.Errorf("at_least only applies to the nodes of of")
	}
	if n.Of != nil && n.AtLeast < 1 {
		return fmt.Errorf("of needs an at_least of one or more, got %d", n.AtLeast)
	}

	children := n.children()
	if n.Group == nil && len(children) == 0 {
		return fmt.Errorf("a gate needs at least one node")
	}
	for i, child := range children {
		if err := child.validate(); err != nil {
			return fmt.Errorf("node %d: %w", i, err)
		}
	}
	return nil
}
