package shamir

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// ErrUnauthorized is returned by CombinePolicy when the shares it is given
// do not satisfy the policy, and so carry no information about the secret.
var ErrUnauthorized = errors.New("the shares do not satisfy the policy")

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

// SplitPolicy splits a secret into one share per leaf of the policy, in the
// order the policy numbers its leaves. A set of shares reconstructs the
// secret exactly when the leaves it was handed to satisfy the policy.
//
// Every gate above a leaf that shares its value, that is every gate but a
// plain OR, adds one byte to the shares below it.
func SplitPolicy(secret []byte, policy Policy) ([][]byte, error) {
	return splitPolicy(rand.Reader, secret, policy)
}

// splitPolicy implements SplitPolicy, reading the random polynomial
// coefficients from random.
func splitPolicy(random io.Reader, secret []byte, policy Policy) ([][]byte, error) {
	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("invalid policy: %w", err)
	}
	if len(secret) == 0 {
		return nil, fmt.Errorf("cannot split an empty secret")
	}

	shares := make([][]byte, 0, policy.Leaves())
	if err := policy.split(random, secret, &shares); err != nil {
		return nil, err
	}
	return shares, nil
}

// split shares the value handed to this node among its leaves, appending one
// share per leaf to shares.
func (p Policy) split(random io.Reader, secret []byte, shares *[][]byte) error {
	if len(p.Children) == 0 {
		*shares = append(*shares, bytes.Clone(secret))
		return nil
	}

	parts := make([][]byte, len(p.Children))
	if p.Threshold == 1 {
		// Split needs a threshold of at least two. An OR gate asks for
		// no sharing at all: every child is handed the whole secret.
		for i := range parts {
			parts[i] = bytes.Clone(secret)
		}
	} else {
		var err error
		parts, err = split(random, secret, len(p.Children), p.Threshold)
		if err != nil {
			return fmt.Errorf("could not split a secret among %d children: %w", len(p.Children), err)
		}
	}

	for i, child := range p.Children {
		if err := child.split(random, parts[i], shares); err != nil {
			return err
		}
	}
	return nil
}

// CombinePolicy reconstructs a secret split by SplitPolicy. The shares are
// given as have, keyed by the index of the leaf each was handed to. It
// returns ErrUnauthorized when they do not satisfy the policy.
func CombinePolicy(policy Policy, have map[int][]byte) ([]byte, error) {
	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("invalid policy: %w", err)
	}

	next := 0
	secret, err := policy.combine(have, &next)
	if err != nil {
		return nil, err
	}
	if secret == nil {
		return nil, ErrUnauthorized
	}
	return secret, nil
}

// combine returns the value handed to this node by its parent, or nil when
// the shares in have do not recover it. Like satisfied, it visits every leaf
// so that the numbering stays in step with split.
func (p Policy) combine(have map[int][]byte, next *int) ([]byte, error) {
	if len(p.Children) == 0 {
		leaf := *next
		*next++
		if share := have[leaf]; len(share) > 0 {
			return share, nil
		}
		return nil, nil
	}

	var parts [][]byte
	for _, child := range p.Children {
		part, err := child.combine(have, next)
		if err != nil {
			return nil, err
		}
		if part != nil {
			parts = append(parts, part)
		}
	}

	if len(parts) < p.Threshold {
		return nil, nil
	}
	if p.Threshold == 1 {
		// An OR gate handed every child the same value.
		return parts[0], nil
	}
	secret, err := Combine(parts)
	if err != nil {
		return nil, fmt.Errorf("could not combine %d parts: %w", len(parts), err)
	}
	return secret, nil
}
