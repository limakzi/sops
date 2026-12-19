package config

import (
	"testing"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/shamir"
	"github.com/stretchr/testify/assert"
)

var sampleConfigWithPolicy = []byte(`
creation_rules:
  - path_regex: ""
    shamir_policy:
      all:
        - group:
            pgp:
            - alice
        - any:
            - group:
                pgp:
                - bob
            - at_least: 2
              of:
                - group:
                    pgp:
                    - auditor1
                - group:
                    age:
                    - age1lzd99uklcjnc0e7d860axevet2cz99ce9pq6tzuzd05l5nr28ams36nvun
                - group:
                    pgp:
                    - auditor3
`)

func TestLoadConfigFileWithPolicy(t *testing.T) {
	leaf := func(group keyGroup) policyNode {
		return policyNode{Group: &group}
	}
	expected := configFile{
		CreationRules: []creationRule{
			{
				PathRegex: "",
				ShamirPolicy: &policyNode{
					All: []policyNode{
						leaf(keyGroup{PGP: []string{"alice"}}),
						{
							Any: []policyNode{
								leaf(keyGroup{PGP: []string{"bob"}}),
								{
									AtLeast: 2,
									Of: []policyNode{
										leaf(keyGroup{PGP: []string{"auditor1"}}),
										leaf(keyGroup{Age: []string{"age1lzd99uklcjnc0e7d860axevet2cz99ce9pq6tzuzd05l5nr28ams36nvun"}}),
										leaf(keyGroup{PGP: []string{"auditor3"}}),
									},
								},
							},
						},
					},
				},
			},
		},
	}

	conf := configFile{}
	err := conf.load(sampleConfigWithPolicy)

	assert.Nil(t, err)
	assert.Equal(t, expected, conf)
}

func TestPolicyNode_validate(t *testing.T) {
	leaf := policyNode{Group: &keyGroup{PGP: []string{"alice"}}}

	tests := map[string]struct {
		node  policyNode
		valid bool
	}{
		"leaf":                {leaf, true},
		"all":                 {policyNode{All: []policyNode{leaf, leaf}}, true},
		"any":                 {policyNode{Any: []policyNode{leaf, leaf}}, true},
		"two of three":        {policyNode{AtLeast: 2, Of: []policyNode{leaf, leaf, leaf}}, true},
		"nested":              {policyNode{All: []policyNode{leaf, {Any: []policyNode{leaf, leaf}}}}, true},
		"empty node":          {policyNode{}, false},
		"leaf and gate":       {policyNode{Group: &keyGroup{}, Any: []policyNode{leaf}}, false},
		"two gates":           {policyNode{All: []policyNode{leaf}, Any: []policyNode{leaf}}, false},
		"empty gate":          {policyNode{All: []policyNode{}}, false},
		"at_least without of": {policyNode{AtLeast: 2, All: []policyNode{leaf, leaf}}, false},
		"of without at_least": {policyNode{Of: []policyNode{leaf, leaf}}, false},
		"invalid child":       {policyNode{All: []policyNode{leaf, {}}}, false},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			err := test.node.validate()
			if test.valid {
				assert.Nil(t, err)
			} else {
				assert.NotNil(t, err)
			}
		})
	}
}

var sampleConfigWithPolicyAndGroups = []byte(`
creation_rules:
  - path_regex: ""
    key_groups:
    - pgp:
      - alice
    shamir_policy:
      any:
        - group:
            pgp:
            - bob
`)

var sampleConfigWithPolicyAndThreshold = []byte(`
creation_rules:
  - path_regex: ""
    shamir_threshold: 2
    shamir_policy:
      any:
        - group:
            pgp:
            - bob
`)

var sampleConfigWithInvalidPolicy = []byte(`
creation_rules:
  - path_regex: ""
    shamir_policy:
      of:
        - group:
            pgp:
            - bob
`)

func TestCreationRuleWithPolicy(t *testing.T) {
	conf, err := parseCreationRuleForFile(parseConfigFile(sampleConfigWithPolicy, t), "/conf/path", "whatever", nil)

	assert.Nil(t, err)
	assert.NotNil(t, conf.Policy)
	assert.Equal(t, shamir.All(
		shamir.Leaf(),
		shamir.Any(
			shamir.Leaf(),
			shamir.AtLeast(2, shamir.Leaf(), shamir.Leaf(), shamir.Leaf()),
		),
	), *conf.Policy)

	// Every leaf of the access structure has a key group, in the same order.
	assert.Equal(t, conf.Policy.Leaves(), len(conf.KeyGroups))
	assert.Equal(t, [][]string{
		{"pgp: alice"},
		{"pgp: bob"},
		{"pgp: auditor1"},
		{"age: age1lzd99uklcjnc0e7d860axevet2cz99ce9pq6tzuzd05l5nr28ams36nvun"},
		{"pgp: auditor3"},
	}, groupIDs(conf.KeyGroups))

	// shamir_threshold stays empty: the access structure replaces it.
	assert.Equal(t, 0, conf.ShamirThreshold)
}

func TestCreationRuleWithoutPolicy(t *testing.T) {
	conf, err := parseCreationRuleForFile(parseConfigFile(sampleConfigWithGroups, t), "/conf/path", "whatever", nil)

	assert.Nil(t, err)
	assert.Nil(t, conf.Policy)
	assert.NotEmpty(t, conf.KeyGroups)
}

func TestCreationRuleWithInvalidPolicy(t *testing.T) {
	tests := map[string][]byte{
		"with key_groups":       sampleConfigWithPolicyAndGroups,
		"with shamir_threshold": sampleConfigWithPolicyAndThreshold,
		"of without at_least":   sampleConfigWithInvalidPolicy,
	}

	for name, config := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := parseCreationRuleForFile(parseConfigFile(config, t), "/conf/path", "whatever", nil)
			assert.NotNil(t, err)
		})
	}
}

func groupIDs(groups []sops.KeyGroup) [][]string {
	result := make([][]string, 0, len(groups))
	for _, group := range groups {
		result = append(result, ids(group))
	}
	return result
}
