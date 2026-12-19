package shamir

import (
	"fmt"
)

// Policy is a monotone access structure, written as a tree of threshold
// gates after Benaloh and Leichter, "Generalized Secret Sharing and
// Monotone Functions" (CRYPTO '88). Every leaf stands for one share, and
// an inner node is recovered once a threshold of its children are. This
// covers any monotone access structure: write the authorized sets as a
// disjunction of conjunctions, that is, as Any of All of the leaves.
//
// The plain (threshold, parts) sharing of Split and Combine is the special
// case of a root whose children are all leaves.
type Policy struct {
	// Threshold is how many children have to be recovered before this
	// node is. It lies between 1 and len(Children). A leaf has no
	// threshold.
	Threshold int
	// Children are the subpolicies of this node. A node without children
	// is a leaf and stands for a single share.
	Children []Policy
}

// Leaf returns a policy that stands for a single share.
func Leaf() Policy {
	return Policy{}
}

// AtLeast returns a policy that is satisfied once threshold of its
// children are.
func AtLeast(threshold int, children ...Policy) Policy {
	return Policy{Threshold: threshold, Children: children}
}

// All returns a policy that is satisfied once every child is, an AND gate.
func All(children ...Policy) Policy {
	return AtLeast(len(children), children...)
}

// Any returns a policy that is satisfied once a single child is, an OR gate.
func Any(children ...Policy) Policy {
	return AtLeast(1, children...)
}

// Validate reports whether a secret can be split along the policy.
func (p Policy) Validate() error {
	if len(p.Children) == 0 {
		if p.Threshold != 0 {
			return fmt.Errorf("a leaf cannot have a threshold, got %d", p.Threshold)
		}
		return nil
	}
	if p.Threshold < 1 {
		return fmt.Errorf("threshold must be at least 1, got %d", p.Threshold)
	}
	if p.Threshold > len(p.Children) {
		return fmt.Errorf("threshold %d exceeds the %d children of the node", p.Threshold, len(p.Children))
	}
	// Every child of a node beyond a plain OR gate holds one part of that
	// node's secret, and Split cannot produce more than 255 parts.
	if len(p.Children) > 255 {
		return fmt.Errorf("a node cannot have more than 255 children, got %d", len(p.Children))
	}
	for i, child := range p.Children {
		if err := child.Validate(); err != nil {
			return fmt.Errorf("child %d: %w", i, err)
		}
	}
	return nil
}

// Leaves returns the number of shares the policy splits a secret into.
func (p Policy) Leaves() int {
	if len(p.Children) == 0 {
		return 1
	}
	leaves := 0
	for _, child := range p.Children {
		leaves += child.Leaves()
	}
	return leaves
}

// Satisfied reports whether the leaves in have satisfy the policy. A leaf is
// named by its index in the order the policy visits its leaves, which is the
// order of the shares SplitPolicy hands out.
func (p Policy) Satisfied(have map[int]bool) bool {
	next := 0
	return p.satisfied(have, &next)
}

// satisfied reports whether the subtree rooted at p is recovered, numbering
// its leaves from *next. It visits every leaf, even once the answer is
// settled, so that the numbering stays in step with SplitPolicy.
func (p Policy) satisfied(have map[int]bool, next *int) bool {
	if len(p.Children) == 0 {
		leaf := *next
		*next++
		return have[leaf]
	}
	recovered := 0
	for _, child := range p.Children {
		if child.satisfied(have, next) {
			recovered++
		}
	}
	return recovered >= p.Threshold
}
