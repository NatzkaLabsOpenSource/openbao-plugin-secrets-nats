package natsbackend

import (
	"context"
	"strings"
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func alg(name string) map[string]interface{} {
	return map[string]interface{}{"algorithm": name}
}

func TestAlgorithmRequiredOnCreate(t *testing.T) {
	c := newTestClient(t)

	assert.Contains(t, c.fails("issue/operator/op1", nil), "operator: algorithm is required")
	assert.Contains(t, c.fails("issue/operator/op1", alg("rsa")), "unsupported algorithm")
	c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))

	msg := c.fails("issue/operator/op1/account/acc1", nil)
	assert.Contains(t, msg, "account: algorithm is required")
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))

	msg = c.fails("issue/operator/op1/account/acc1/user/u1", nil)
	assert.Contains(t, msg, "user: algorithm is required")
	c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmMLDSA44))
}

func TestAlgorithmChangesOnlyFromEd25519ToMLDSA(t *testing.T) {
	c := newTestClient(t)
	paths := []string{
		"issue/operator/op1",
		"issue/operator/op1/account/acc1",
	}
	for _, path := range paths {
		c.ok(path, alg(AlgorithmMLDSA44))
	}
	for _, path := range paths {
		c.ok(path, nil)
		c.ok(path, alg(AlgorithmMLDSA44))
		for _, requested := range []string{AlgorithmEd25519, AlgorithmMLDSA65} {
			msg := c.fails(path, alg(requested))
			assert.Contains(t, msg, "algorithm can only be changed from ed25519 to mldsa44, mldsa65 or mldsa87")
		}
		assert.Equal(t, AlgorithmMLDSA44, c.read(path)["algorithm"])
	}
}

func TestPostQuantumChain(t *testing.T) {
	cases := []struct {
		name string
		alg  nkeys.Alg
	}{
		{AlgorithmMLDSA44, nkeys.AlgMLDSA44},
		{AlgorithmMLDSA65, nkeys.AlgMLDSA65},
		{AlgorithmMLDSA87, nkeys.AlgMLDSA87},
	}
	for _, a := range cases {
		t.Run(a.name, func(t *testing.T) {
			c := newTestClient(t)
			c.ok("issue/operator/op1", map[string]interface{}{
				"algorithm":           a.name,
				"createSystemAccount": true,
				"claims":              operatorClaimsWith(signingKey("opsk", a.name)),
			})
			c.ok("issue/operator/op1/account/acc1", map[string]interface{}{
				"algorithm":     a.name,
				"useSigningKey": "opsk",
				"claims":        accountClaimsWith(signingKey("ask", a.name)),
			})
			c.ok("issue/operator/op1/account/acc1/user/u1", alg(a.name))
			c.ok("issue/operator/op1/account/acc1/user/u2", map[string]interface{}{
				"algorithm":     a.name,
				"useSigningKey": "ask",
			})

			opKey := c.read("nkey/operator/op1")
			opSigningKey := c.read("nkey/operator/op1/signing/opsk")
			assert.Equal(t, a.name, opKey["algorithm"])
			assert.NotEqual(t, opKey["id"], opKey["publicKey"])
			assert.True(t, strings.HasPrefix(opKey["id"].(string), "OPQ"))

			oc := c.operatorClaims("op1")
			assert.Equal(t, opKey["id"], oc.Subject)
			assert.Equal(t, opKey["publicKey"], oc.PublicKey)
			assert.Equal(t, c.read("issue/operator/op1/account/sys")["accountId"], oc.SystemAccount)
			assert.True(t, oc.HasSigningKey(opSigningKey["publicKey"].(string)))

			accKey := c.read("nkey/operator/op1/account/acc1")
			accountID := c.read("issue/operator/op1/account/acc1")["accountId"]
			assert.Equal(t, accKey["id"], accountID)
			ac := c.accountClaims("op1", "acc1")
			assert.Equal(t, accountID, ac.Subject)
			assert.Equal(t, accKey["publicKey"], ac.PublicKey)
			assert.Equal(t, opSigningKey["id"], ac.Issuer)

			uc, kp := c.userClaims("op1", "acc1", "u1")
			assert.Equal(t, c.read("nkey/operator/op1/account/acc1/user/u1")["id"], uc.Subject)
			assert.Empty(t, uc.IssuerAccount)
			assert.Equal(t, a.alg, kp.Algorithm())

			uc, _ = c.userClaims("op1", "acc1", "u2")
			assert.Equal(t, accountID, uc.IssuerAccount)
			assert.Equal(t, c.read("nkey/operator/op1/account/acc1/signing/ask")["id"], uc.Issuer)
		})
	}
}

func TestAlgorithmSignerRules(t *testing.T) {
	t.Run("an ed25519 operator cannot sign post-quantum keys", func(t *testing.T) {
		c := newTestClient(t)
		msg := c.fails("issue/operator/op1", map[string]interface{}{
			"algorithm": AlgorithmEd25519,
			"claims":    operatorClaimsWith(signingKey("opsk", AlgorithmMLDSA44)),
		})
		assert.Contains(t, msg, "an ed25519 operator cannot have mldsa44 signing key opsk")

		c.ok("issue/operator/op1", alg(AlgorithmEd25519))
		msg = c.fails("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))
		assert.Contains(t, msg, "an ed25519 operator key cannot sign an mldsa44 account")

		msg = c.fails("issue/operator/op1/account/acc1", map[string]interface{}{
			"algorithm": AlgorithmEd25519,
			"claims":    accountClaimsWith(signingKey("ask", AlgorithmMLDSA44)),
		})
		assert.Contains(t, msg, "cannot sign an account with mldsa44 signing key ask")
	})

	t.Run("an ed25519 operator signing key cannot sign a post-quantum account", func(t *testing.T) {
		c := newTestClient(t)
		c.ok("issue/operator/op1", map[string]interface{}{
			"algorithm": AlgorithmMLDSA44,
			"claims":    operatorClaimsWith(signingKey("ed", AlgorithmEd25519)),
		})
		msg := c.fails("issue/operator/op1/account/acc1", map[string]interface{}{
			"algorithm":     AlgorithmMLDSA44,
			"useSigningKey": "ed",
		})
		assert.Contains(t, msg, "an ed25519 operator key cannot sign an mldsa44 account")

		c.ok("issue/operator/op1/account/acc1", map[string]interface{}{
			"algorithm":     AlgorithmEd25519,
			"useSigningKey": "ed",
		})
		c.ok("issue/operator/op1/account/acc2", alg(AlgorithmEd25519))
		token := c.read("jwt/operator/op1/account/acc2")["jwt"].(string)
		assert.Equal(t, "ML-DSA-44", jwtAlgorithm(t, token))
	})

	t.Run("an ed25519 account signing key cannot sign a post-quantum user", func(t *testing.T) {
		c := newTestClient(t)
		c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
		c.ok("issue/operator/op1/account/acc1", map[string]interface{}{
			"algorithm": AlgorithmMLDSA44,
			"claims":    accountClaimsWith(signingKey("ed", AlgorithmEd25519)),
		})
		c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmEd25519))
		uc, kp := c.userClaims("op1", "acc1", "u1")
		assert.Equal(t, nkeys.AlgEd25519, kp.Algorithm())
		assert.Empty(t, uc.PublicKey)

		msg := c.fails("issue/operator/op1/account/acc1/user/u2", map[string]interface{}{
			"algorithm":     AlgorithmMLDSA44,
			"useSigningKey": "ed",
		})
		assert.Contains(t, msg, "an ed25519 account key cannot sign an mldsa44 user")
		c.ok("issue/operator/op1/account/acc1/user/u2", map[string]interface{}{
			"algorithm":     AlgorithmEd25519,
			"useSigningKey": "ed",
		})
	})
}

func jwtAlgorithm(t *testing.T, token string) string {
	t.Helper()
	ut, err := jwt.ParseUnverified(token)
	require.NoError(t, err)
	return ut.Algorithm()
}

func TestSigningKeyAlgorithms(t *testing.T) {
	c := newTestClient(t)
	withKeys := func(keys ...interface{}) map[string]interface{} {
		return map[string]interface{}{
			"claims": map[string]interface{}{
				"operator": map[string]interface{}{"signingKeys": keys},
			},
		}
	}
	c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))

	msg := c.fails("issue/operator/op1", withKeys("sk1"))
	assert.Contains(t, msg, "operator signing key sk1: algorithm is required")

	c.ok("issue/operator/op1", withKeys(
		signingKey("sk1", AlgorithmMLDSA65),
		signingKey("sk2", AlgorithmEd25519),
	))
	claims := c.read("issue/operator/op1")["claims"].(map[string]interface{})
	expected := []interface{}{
		signingKey("sk1", AlgorithmMLDSA65),
		signingKey("sk2", AlgorithmEd25519),
	}
	assert.Equal(t, expected, claims["operator"].(map[string]interface{})["signingKeys"])
	assert.Equal(t, AlgorithmMLDSA65, c.read("nkey/operator/op1/signing/sk1")["algorithm"])

	// an existing key may be listed without its algorithm, or by its bare name
	c.ok("issue/operator/op1", withKeys("sk1", map[string]interface{}{"name": "sk2"}))

	msg = c.fails("issue/operator/op1", withKeys(signingKey("sk1", AlgorithmMLDSA44)))
	assert.Contains(t, msg, "operator signing key sk1: algorithm cannot be changed")
	assert.Contains(t, c.fails("issue/operator/op1", withKeys("sk1", "sk1")), "listed twice")
	msg = c.fails("issue/operator/op1", withKeys(map[string]interface{}{"algorithm": AlgorithmEd25519}))
	assert.Contains(t, msg, "name is required")
}

func TestRevocationUsesUserID(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))
	c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmMLDSA44))
	userID := c.read("nkey/operator/op1/account/acc1/user/u1")["id"].(string)

	c.delete("issue/operator/op1/account/acc1/user/u1")

	ac := c.accountClaims("op1", "acc1")
	assert.Contains(t, ac.Revocations, userID)
	vr := &jwt.ValidationResults{}
	ac.Validate(vr)
	assert.Empty(t, vr.Errors())
}

func TestPushUserFollowsExistingSystemAccount(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
	c.ok("issue/operator/op1/account/sys", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1", map[string]interface{}{"createSystemAccount": true})

	pushUser := c.read("issue/operator/op1/account/sys/user/default-push")
	assert.Equal(t, AlgorithmEd25519, pushUser["algorithm"])
	c.ok("issue/operator/op1", map[string]interface{}{"createSystemAccount": true})
}

func TestStoredChildrenAreChecked(t *testing.T) {
	t.Run("an operator cannot be created over accounts it cannot sign", func(t *testing.T) {
		c := newTestClient(t)
		c.fails("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))

		msg := c.fails("issue/operator/op1", alg(AlgorithmEd25519))
		assert.Contains(t, msg, "an ed25519 operator key cannot sign an mldsa44 account acc1")
		assert.True(t, c.request(logical.ReadOperation, "issue/operator/op1", nil).IsError())
		c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
	})

	t.Run("an account cannot be recreated over users it cannot sign", func(t *testing.T) {
		c := newTestClient(t)
		c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
		c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))
		c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmMLDSA44))
		c.delete("issue/operator/op1/account/acc1")

		msg := c.fails("issue/operator/op1/account/acc1", alg(AlgorithmEd25519))
		assert.Contains(t, msg, "an ed25519 account key cannot sign an mldsa44 user u1")
		c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))
	})

	t.Run("an account signing key added later must be able to sign stored users", func(t *testing.T) {
		c := newTestClient(t)
		c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
		c.ok("issue/operator/op1/account/acc1", map[string]interface{}{
			"algorithm": AlgorithmMLDSA44,
			"claims":    accountClaimsWith(signingKey("ask1", AlgorithmMLDSA44)),
		})
		c.ok("issue/operator/op1/account/acc1/user/u1", map[string]interface{}{
			"algorithm":     AlgorithmMLDSA44,
			"useSigningKey": "ask1",
		})
		c.delete("issue/operator/op1/account/acc1")
		c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))

		msg := c.fails("issue/operator/op1/account/acc1", map[string]interface{}{
			"claims": accountClaimsWith(signingKey("ask1", AlgorithmEd25519)),
		})
		assert.Contains(t, msg, "an ed25519 account key cannot sign an mldsa44 user u1")
		resp := c.request(logical.ReadOperation, "nkey/operator/op1/account/acc1/signing/ask1", nil)
		assert.True(t, resp.IsError())
	})

	t.Run("an operator signing key added later must be able to sign stored accounts", func(t *testing.T) {
		c := newTestClient(t)
		c.fails("issue/operator/op1/account/acc1", map[string]interface{}{
			"algorithm":     AlgorithmMLDSA44,
			"useSigningKey": "opsk1",
		})
		msg := c.fails("issue/operator/op1", alg(AlgorithmEd25519))
		assert.Contains(t, msg, "an ed25519 operator key cannot sign an mldsa44 account acc1")
		assert.True(t, c.request(logical.ReadOperation, "issue/operator/op1", nil).IsError())

		// stored, but re-signing acc1 fails until opsk1 exists
		msg = c.fails("issue/operator/op1", alg(AlgorithmMLDSA44))
		assert.Contains(t, msg, "operator signing nkey does not exist: opsk1")

		msg = c.fails("issue/operator/op1", map[string]interface{}{
			"claims": operatorClaimsWith(signingKey("opsk1", AlgorithmEd25519)),
		})
		assert.Contains(t, msg, "an ed25519 operator key cannot sign an mldsa44 account acc1")
		resp := c.request(logical.ReadOperation, "nkey/operator/op1/signing/opsk1", nil)
		assert.True(t, resp.IsError())
		c.ok("issue/operator/op1", map[string]interface{}{
			"claims": operatorClaimsWith(signingKey("opsk1", AlgorithmMLDSA44)),
		})
	})

	t.Run("createSystemAccount cannot create a sys account over users it cannot sign", func(t *testing.T) {
		c := newTestClient(t)
		c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
		c.ok("issue/operator/op1/account/sys", alg(AlgorithmMLDSA44))
		c.ok("issue/operator/op1/account/sys/user/default-push", alg(AlgorithmMLDSA44))
		c.delete("issue/operator/op1/account/sys")
		c.delete("issue/operator/op1")

		msg := c.fails("issue/operator/op1", map[string]interface{}{
			"algorithm":           AlgorithmEd25519,
			"createSystemAccount": true,
		})
		assert.Contains(t, msg, "an ed25519 account key cannot sign an mldsa44 user default-push")
		assert.True(t, c.request(logical.ReadOperation, "issue/operator/op1", nil).IsError())
		assert.True(t, c.request(logical.ReadOperation, "nkey/operator/op1", nil).IsError())
	})

	t.Run("a stored key must have the requested algorithm", func(t *testing.T) {
		c := newTestClient(t)
		c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
		seed, _ := newSeed(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519)
		path := getAccountNkeyPath("op1", "acc1")
		require.NoError(t, storeInStorage(context.Background(), c.s, path, &NKeyStorage{Seed: []byte(seed)}))

		msg := c.fails("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))
		assert.Contains(t, msg, "is ed25519, not mldsa44")
		c.ok("issue/operator/op1/account/acc1", alg(AlgorithmEd25519))
		assert.Equal(t, seed, c.read("nkey/operator/op1/account/acc1")["seed"])
	})
}
