package shamir

import (
	"bytes"
	"errors"
	"reflect"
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

// nested is an access structure that mixes all three kinds of gate:
// leaf 0 AND (leaf 1 OR two of leaves 2, 3 and 4).
var nested = All(Leaf(), Any(Leaf(), AtLeast(2, Leaf(), Leaf(), Leaf())))

func TestSplitCombinePolicy_everyAuthorizedSubset(t *testing.T) {
	secret := []byte("test")

	policies := map[string]Policy{
		"leaf":          Leaf(),
		"and":           All(Leaf(), Leaf()),
		"or":            Any(Leaf(), Leaf(), Leaf()),
		"two of three":  AtLeast(2, Leaf(), Leaf(), Leaf()),
		"or of ands":    Any(All(Leaf(), Leaf()), All(Leaf(), Leaf())),
		"and of or":     nested,
		"two of groups": AtLeast(2, Leaf(), All(Leaf(), Leaf()), Any(Leaf(), Leaf())),
	}

	for name, policy := range policies {
		t.Run(name, func(t *testing.T) {
			shares, err := SplitPolicy(secret, policy)
			if err != nil {
				t.Fatalf("SplitPolicy: %v", err)
			}
			if len(shares) != policy.Leaves() {
				t.Fatalf("got %d shares, want %d", len(shares), policy.Leaves())
			}

			leaves := policy.Leaves()
			for subset := 0; subset < 1<<leaves; subset++ {
				have := make(map[int][]byte)
				present := make(map[int]bool)
				for leaf := range leaves {
					if subset&(1<<leaf) != 0 {
						have[leaf] = shares[leaf]
						present[leaf] = true
					}
				}

				got, err := CombinePolicy(policy, have)
				if policy.Satisfied(present) {
					if err != nil {
						t.Fatalf("CombinePolicy(%b): %v", subset, err)
					}
					if !bytes.Equal(got, secret) {
						t.Fatalf("CombinePolicy(%b) = %v, want %v", subset, got, secret)
					}
					continue
				}
				if !errors.Is(err, ErrUnauthorized) {
					t.Fatalf("CombinePolicy(%b) = %v, %v; want ErrUnauthorized", subset, got, err)
				}
			}
		})
	}
}

func TestSplitPolicy_shareLength(t *testing.T) {
	secret := []byte("test")

	shares, err := SplitPolicy(secret, nested)
	if err != nil {
		t.Fatalf("SplitPolicy: %v", err)
	}

	// The root shares its secret among both children, which costs a byte.
	// The OR gate below it hands out copies, which costs nothing, and the
	// two of three gate below that costs another byte.
	want := []int{5, 5, 6, 6, 6}
	for leaf, share := range shares {
		if len(share) != want[leaf] {
			t.Fatalf("leaf %d has a share of %d bytes, want %d", leaf, len(share), want[leaf])
		}
	}
}

func TestSplitPolicy_invalid(t *testing.T) {
	if _, err := SplitPolicy([]byte("test"), AtLeast(3, Leaf(), Leaf())); err == nil {
		t.Fatalf("expect error for an invalid policy")
	}

	if _, err := SplitPolicy(nil, All(Leaf(), Leaf())); err == nil {
		t.Fatalf("expect error for an empty secret")
	}

	random := failingReader{err: errors.New("no entropy")}
	if _, err := splitPolicy(random, []byte("test"), nested); !errors.Is(err, random.err) {
		t.Fatalf("expect error wrapping %v, got %v", random.err, err)
	}

	// An OR gate needs no randomness of its own, so this reaches the gate
	// below it.
	if _, err := splitPolicy(random, []byte("test"), Any(All(Leaf(), Leaf()))); !errors.Is(err, random.err) {
		t.Fatalf("expect error wrapping %v from a nested gate, got %v", random.err, err)
	}
}

func TestCombinePolicy_invalid(t *testing.T) {
	if _, err := CombinePolicy(AtLeast(3, Leaf(), Leaf()), nil); err == nil {
		t.Fatalf("expect error for an invalid policy")
	}

	// Two shares of different lengths cannot come from the same gate.
	have := map[int][]byte{0: []byte("abc"), 1: []byte("ab")}
	_, err := CombinePolicy(All(Leaf(), Leaf()), have)
	if err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expect an error about the shares, got %v", err)
	}

	_, err = CombinePolicy(Any(All(Leaf(), Leaf())), have)
	if err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expect an error about the shares from a nested gate, got %v", err)
	}
}

// countingReader is a deterministic io.Reader, so that two splits of the
// same secret can be compared byte for byte.
type countingReader struct {
	n byte
}

func (r *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		r.n++
		p[i] = r.n
	}
	return len(p), nil
}

func TestSplitPolicy_flatPolicyKeepsTheShareFormat(t *testing.T) {
	secret := []byte("test")
	policy := AtLeast(2, Leaf(), Leaf(), Leaf())

	got, err := splitPolicy(&countingReader{}, secret, policy)
	if err != nil {
		t.Fatalf("splitPolicy: %v", err)
	}
	want, err := split(&countingReader{}, secret, 3, 2)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("splitPolicy gave %v, want the %v of split", got, want)
	}

	// Shares written by Split are read back by CombinePolicy,
	recovered, err := CombinePolicy(policy, map[int][]byte{0: want[0], 2: want[2]})
	if err != nil {
		t.Fatalf("CombinePolicy on the shares of split: %v", err)
	}
	if !bytes.Equal(recovered, secret) {
		t.Fatalf("CombinePolicy gave %v, want %v", recovered, secret)
	}

	// and shares written by SplitPolicy are read back by Combine.
	recovered, err = Combine([][]byte{got[1], got[2]})
	if err != nil {
		t.Fatalf("Combine on the shares of splitPolicy: %v", err)
	}
	if !bytes.Equal(recovered, secret) {
		t.Fatalf("Combine gave %v, want %v", recovered, secret)
	}
}
