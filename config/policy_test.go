package config

import (
	"testing"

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
                    - first auditor
                - group:
                    age:
                    - age1lzd99uklcjnc0e7d860axevet2cz99ce9pq6tzuzd05l5nr28ams36nvun
                - group:
                    pgp:
                    - third auditor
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
										leaf(keyGroup{PGP: []string{"first auditor"}}),
										leaf(keyGroup{Age: []string{"age1lzd99uklcjnc0e7d860axevet2cz99ce9pq6tzuzd05l5nr28ams36nvun"}}),
										leaf(keyGroup{PGP: []string{"third auditor"}}),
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
