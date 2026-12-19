package config

import (
	"fmt"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/shamir"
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

// threshold returns how many of a gate's nodes have to be recovered before
// the gate is.
func (n policyNode) threshold() int {
	switch {
	case n.All != nil:
		return len(n.All)
	case n.Any != nil:
		return 1
	default:
		return n.AtLeast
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

// accessStructure turns the node into an access structure, appending the key
// group of every leaf below it to groups. The order is the order in which the
// access structure numbers its leaves, so that a share and the key group that
// recovers it share an index.
func (n policyNode) accessStructure(groups *[]sops.KeyGroup) (shamir.Policy, error) {
	if n.Group != nil {
		group, err := extractMasterKeys(*n.Group)
		if err != nil {
			return shamir.Policy{}, err
		}
		*groups = append(*groups, group)
		return shamir.Leaf(), nil
	}

	children := make([]shamir.Policy, 0, len(n.children()))
	for i, child := range n.children() {
		structure, err := child.accessStructure(groups)
		if err != nil {
			return shamir.Policy{}, fmt.Errorf("node %d: %w", i, err)
		}
		children = append(children, structure)
	}
	return shamir.AtLeast(n.threshold(), children...), nil
}

// getPolicyFromCreationRule returns the access structure of a creation rule
// along with the key group of each of its leaves, or nothing when the rule
// sets no shamir_policy.
func getPolicyFromCreationRule(cRule *creationRule) (*shamir.Policy, []sops.KeyGroup, error) {
	if cRule.ShamirPolicy == nil {
		return nil, nil, nil
	}
	if len(cRule.KeyGroups) > 0 {
		return nil, nil, fmt.Errorf("cannot use both key_groups and shamir_policy in the same creation rule")
	}
	if cRule.ShamirThreshold != 0 {
		return nil, nil, fmt.Errorf("cannot use both shamir_threshold and shamir_policy in the same creation rule")
	}
	if err := cRule.ShamirPolicy.validate(); err != nil {
		return nil, nil, fmt.Errorf("invalid shamir_policy: %w", err)
	}

	var groups []sops.KeyGroup
	structure, err := cRule.ShamirPolicy.accessStructure(&groups)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid shamir_policy: %w", err)
	}
	if err := structure.Validate(); err != nil {
		return nil, nil, fmt.Errorf("invalid shamir_policy: %w", err)
	}
	return &structure, groups, nil
}
