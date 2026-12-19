package shamir

import (
	"testing"
)

func TestPolicy_Validate(t *testing.T) {
	tests := map[string]struct {
		policy Policy
		valid  bool
	}{
		"leaf":                  {Leaf(), true},
		"two of three":          {AtLeast(2, Leaf(), Leaf(), Leaf()), true},
		"and":                   {All(Leaf(), Leaf()), true},
		"or":                    {Any(Leaf(), Leaf()), true},
		"nested":                {All(Leaf(), Any(Leaf(), AtLeast(2, Leaf(), Leaf(), Leaf()))), true},
		"leaf with threshold":   {Policy{Threshold: 2}, false},
		"zero threshold":        {AtLeast(0, Leaf(), Leaf()), false},
		"negative threshold":    {AtLeast(-1, Leaf(), Leaf()), false},
		"threshold above width": {AtLeast(3, Leaf(), Leaf()), false},
		"invalid child":         {All(Leaf(), AtLeast(3, Leaf())), false},
		"too many children":     {Any(make([]Policy, 256)...), false},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			err := test.policy.Validate()
			if test.valid && err != nil {
				t.Fatalf("expect a valid policy, got %v", err)
			}
			if !test.valid && err == nil {
				t.Fatalf("expect an invalid policy")
			}
		})
	}
}

func TestPolicy_Leaves(t *testing.T) {
	tests := map[string]struct {
		policy Policy
		leaves int
	}{
		"leaf":         {Leaf(), 1},
		"two of three": {AtLeast(2, Leaf(), Leaf(), Leaf()), 3},
		"nested":       {All(Leaf(), Any(Leaf(), AtLeast(2, Leaf(), Leaf(), Leaf()))), 5},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if got := test.policy.Leaves(); got != test.leaves {
				t.Fatalf("got %d leaves, want %d", got, test.leaves)
			}
		})
	}
}

func TestPolicy_Satisfied(t *testing.T) {
	// Either leaf 0 together with any of leaves 1, 2 and 3, or both of
	// leaves 4 and 5: (0 AND (1 OR 2 OR 3)) OR (4 AND 5).
	policy := Any(
		All(Leaf(), Any(Leaf(), Leaf(), Leaf())),
		All(Leaf(), Leaf()),
	)

	tests := map[string]struct {
		have      []int
		satisfied bool
	}{
		"nothing":            {nil, false},
		"first alone":        {[]int{0}, false},
		"first and one more": {[]int{0, 1}, true},
		"first and last":     {[]int{0, 3}, true},
		"second branch":      {[]int{4, 5}, true},
		"half of each":       {[]int{0, 4}, false},
		"unrelated leaf":     {[]int{2}, false},
		"everything":         {[]int{0, 1, 2, 3, 4, 5}, true},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			have := make(map[int]bool, len(test.have))
			for _, leaf := range test.have {
				have[leaf] = true
			}

			if got := policy.Satisfied(have); got != test.satisfied {
				t.Fatalf("Satisfied(%v) = %v, want %v", test.have, got, test.satisfied)
			}
		})
	}
}
