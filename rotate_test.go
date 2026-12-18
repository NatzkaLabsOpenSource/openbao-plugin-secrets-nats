package natsbackend

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (c *testClient) previousKey(path string) map[string]interface{} {
	c.t.Helper()
	status := c.read(path)["status"].(map[string]interface{})
	previous, _ := status["previousKey"].(map[string]interface{})
	return previous
}

// expireRetiredAccountKey moves the drop time of an account's retired key into the past.
func (c *testClient) expireRetiredAccountKey(operator, account string) {
	c.t.Helper()
	path := getAccountNkeyPath(operator, account)
	key, err := readNkey(context.Background(), c.s, path)
	require.NoError(c.t, err)
	require.NotNil(c.t, key.Previous)
	key.Previous.DropAt = time.Now().Unix() - 1
	require.NoError(c.t, storeInStorage(context.Background(), c.s, path, key))
}

func (c *testClient) periodic() {
	c.t.Helper()
	require.NoError(c.t, c.b.periodicFunc(context.Background(), &logical.Request{Storage: c.s}))
}

func TestOperatorRotation(t *testing.T) {
	c := newTestClient(t)
	operator := map[string]interface{}{
		"algorithm":           AlgorithmEd25519,
		"createSystemAccount": true,
		"claims":              operatorClaimsWith(signingKey("opsk1", AlgorithmEd25519)),
	}
	c.ok("issue/operator/op1", operator)
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc2", map[string]interface{}{
		"algorithm":     AlgorithmEd25519,
		"useSigningKey": "opsk1",
	})
	oldKey := c.read("nkey/operator/op1")
	opsk1 := c.read("nkey/operator/op1/signing/opsk1")

	operator["algorithm"] = AlgorithmMLDSA44
	c.ok("issue/operator/op1", operator)

	// still signed by the retired ed25519 key, which cannot sign ML-DSA keys
	msg := c.fails("issue/operator/op1/account/acc1", map[string]interface{}{
		"claims": accountClaimsWith(signingKey("ask1", AlgorithmMLDSA44)),
	})
	assert.Contains(t, msg, "an ed25519 operator key cannot sign an account with mldsa44 signing key ask1")

	newKey := c.read("nkey/operator/op1")
	assert.Equal(t, AlgorithmMLDSA44, newKey["algorithm"])
	oc := c.operatorClaims("op1")
	assert.Equal(t, newKey["id"], oc.Subject)
	assert.True(t, oc.HasSigningKey(oldKey["publicKey"].(string)))
	assert.True(t, oc.HasSigningKey(opsk1["publicKey"].(string)))

	previous := c.previousKey("issue/operator/op1")
	require.NotNil(t, previous)
	assert.Equal(t, oldKey["id"], previous["id"])
	assert.Equal(t, AlgorithmEd25519, previous["algorithm"])
	assert.ElementsMatch(t, []interface{}{"acc1", "sys"}, previous["usedBy"])

	// servers that still run the old operator JWT trust only the retired key
	assert.Equal(t, oldKey["id"], c.accountClaims("op1", "acc1").Issuer)
	assert.Equal(t, opsk1["id"], c.accountClaims("op1", "acc2").Issuer)
	c.ok("issue/operator/op1/account/acc3", alg(AlgorithmEd25519))
	assert.Equal(t, oldKey["id"], c.accountClaims("op1", "acc3").Issuer)
	c.periodic()
	assert.NotNil(t, c.previousKey("issue/operator/op1"), "dropped while accounts use it")

	// keeps acc1's own retired key, so the periodic run does not re-sign acc1
	c.ok("issue/operator/op1/account/acc1/user/u1", map[string]interface{}{
		"algorithm": AlgorithmEd25519,
		"credsTTL":  3600,
	})
	acc1JWT := c.read("jwt/operator/op1/account/acc1")["jwt"].(string)
	for _, account := range []string{"acc1", "acc3", "sys"} {
		c.ok("issue/operator/op1/account/"+account, alg(AlgorithmMLDSA44))
		assert.Equal(t, newKey["id"], c.accountClaims("op1", account).Issuer)
	}

	// as after a re-sign that failed
	stale := &JWTStorage{JWT: acc1JWT}
	require.NoError(t, storeInStorage(context.Background(), c.s, getAccountJWTPath("op1", "acc1"), stale))
	c.periodic()
	assert.Equal(t, []interface{}{"acc1"}, c.previousKey("issue/operator/op1")["usedBy"])

	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))
	c.periodic()

	assert.Nil(t, c.previousKey("issue/operator/op1"))
	oc = c.operatorClaims("op1")
	assert.False(t, oc.HasSigningKey(oldKey["publicKey"].(string)))
	assert.True(t, oc.HasSigningKey(opsk1["publicKey"].(string)))
}

func TestAccountRotation(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
	account := map[string]interface{}{
		"algorithm": AlgorithmEd25519,
		"claims":    accountClaimsWith(signingKey("ask1", AlgorithmEd25519)),
	}
	c.ok("issue/operator/op1/account/acc1", account)
	c.ok("issue/operator/op1/account/acc1/user/u1", map[string]interface{}{
		"algorithm": AlgorithmEd25519,
		"credsTTL":  3600,
	})
	c.ok("issue/operator/op1/account/acc1/user/u2", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc1/user/u3", map[string]interface{}{
		"algorithm":     AlgorithmEd25519,
		"useSigningKey": "ask1",
	})
	accountID := c.read("issue/operator/op1/account/acc1")["accountId"]
	oldKey := c.read("nkey/operator/op1/account/acc1")
	oldCreds, _ := c.userClaims("op1", "acc1", "u1")

	account["algorithm"] = AlgorithmMLDSA44
	resp := c.request(logical.UpdateOperation, "issue/operator/op1/account/acc1", account)
	require.False(t, resp.IsError(), "%v", resp)
	assert.Equal(t, []string{"users without credsTTL must fetch new creds: u2"}, resp.Warnings)

	newKey := c.read("nkey/operator/op1/account/acc1")
	assert.Equal(t, AlgorithmMLDSA44, newKey["algorithm"])
	assert.Equal(t, accountID, c.read("issue/operator/op1/account/acc1")["accountId"])
	ac := c.accountClaims("op1", "acc1")
	assert.Equal(t, accountID, ac.Subject)
	assert.Equal(t, newKey["publicKey"], ac.PublicKey)
	assert.True(t, ac.SigningKeys.Contains(oldKey["publicKey"].(string)))

	previous := c.previousKey("issue/operator/op1/account/acc1")
	require.NotNil(t, previous)
	assert.Equal(t, oldKey["id"], previous["id"])
	assert.InDelta(t, time.Now().Unix()+3600, previous["dropAt"], 5)

	uc, _ := c.userClaims("op1", "acc1", "u1")
	assert.Equal(t, newKey["id"], uc.Issuer)
	assert.Equal(t, accountID, uc.IssuerAccount)
	uc, _ = c.userClaims("op1", "acc1", "u3")
	assert.Equal(t, c.read("nkey/operator/op1/account/acc1/signing/ask1")["id"], uc.Issuer)
	assert.True(t, ac.DidSign(oldCreds), "creds handed out before the rotation stay valid")

	c.expireRetiredAccountKey("op1", "acc1")
	c.periodic()
	assert.Nil(t, c.previousKey("issue/operator/op1/account/acc1"))
	ac = c.accountClaims("op1", "acc1")
	assert.False(t, ac.SigningKeys.Contains(oldKey["publicKey"].(string)))
	assert.False(t, ac.DidSign(oldCreds))
}

func TestRetiredAccountKeyKeptUntilPushed(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", map[string]interface{}{
		"algorithm":           AlgorithmMLDSA44,
		"createSystemAccount": true,
		"syncAccountServer":   true,
		"claims": map[string]interface{}{
			"operator": map[string]interface{}{
				"accountServerUrl": "nats://127.0.0.1:1",
			},
		},
	})
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))

	c.expireRetiredAccountKey("op1", "acc1")
	c.periodic()
	assert.NotNil(t, c.previousKey("issue/operator/op1/account/acc1"))

	// a push in the rotation's second may still be of the old JWT
	ctx := context.Background()
	issue, err := readAccountIssue(ctx, c.s, IssueAccountParameters{Operator: "op1", Account: "acc1"})
	require.NoError(t, err)
	key, err := readNkey(ctx, c.s, getAccountNkeyPath("op1", "acc1"))
	require.NoError(t, err)
	issue.Status.AccountServer.LastSync = key.Previous.RetiredAt
	require.NoError(t, storeInStorage(ctx, c.s, getAccountIssuePath("op1", "acc1"), issue))
	c.periodic()
	assert.NotNil(t, c.previousKey("issue/operator/op1/account/acc1"))
}

func TestRetiredAccountKeyDroppedWithoutAccountServer(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", map[string]interface{}{
		"algorithm":         AlgorithmMLDSA44,
		"syncAccountServer": true,
	})
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))

	c.expireRetiredAccountKey("op1", "acc1")
	c.periodic()
	assert.Nil(t, c.previousKey("issue/operator/op1/account/acc1"))
}

// failingPuts fails writes to path inside transactions.
type failingPuts struct {
	logical.TransactionalStorage
	path string
}

func (s failingPuts) BeginTx(ctx context.Context) (logical.Transaction, error) {
	txn, err := s.TransactionalStorage.BeginTx(ctx)
	return failingTxn{Transaction: txn, path: s.path}, err
}

type failingTxn struct {
	logical.Transaction
	path string
}

func (t failingTxn) Put(ctx context.Context, entry *logical.StorageEntry) error {
	if entry.Key == t.path {
		return errors.New("put failed")
	}
	return t.Transaction.Put(ctx, entry)
}

func TestRetiredAccountKeyKeptWhenResignFails(t *testing.T) {
	ctx := context.Background()
	s := transactionalStorage(t)
	c := newTestClientOn(t, s, logical.TestSystemView())
	c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))
	c.expireRetiredAccountKey("op1", "acc1")

	issue, err := readAccountIssue(ctx, s, IssueAccountParameters{Operator: "op1", Account: "acc1"})
	require.NoError(t, err)
	key, err := readNkey(ctx, s, getAccountNkeyPath("op1", "acc1"))
	require.NoError(t, err)
	failing := failingPuts{
		TransactionalStorage: s.(logical.TransactionalStorage),
		path:                 getAccountJWTPath("op1", "acc1"),
	}
	_, err = dropRetiredAccountKey(ctx, failing, issue, key)
	require.Error(t, err)
	assert.NotNil(t, c.previousKey("issue/operator/op1/account/acc1"))
}

func TestAccountRotationNeedsPostQuantumSigner(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmEd25519))

	msg := c.fails("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))
	assert.Contains(t, msg, "an ed25519 operator key cannot sign an mldsa44 account")
	assert.Equal(t, AlgorithmEd25519, c.read("nkey/operator/op1/account/acc1")["algorithm"])
}

func TestUserRotation(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))
	c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmEd25519))
	oldID := c.read("nkey/operator/op1/account/acc1/user/u1")["id"].(string)

	c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmMLDSA44))

	newKey := c.read("nkey/operator/op1/account/acc1/user/u1")
	assert.Equal(t, AlgorithmMLDSA44, newKey["algorithm"])
	assert.Contains(t, c.accountClaims("op1", "acc1").Revocations, oldID)
	uc, _ := c.userClaims("op1", "acc1", "u1")
	assert.Equal(t, newKey["id"], uc.Subject)

	// users sign nothing, so they may go back to ed25519, e.g. for clients without ML-DSA support
	c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmEd25519))
	assert.Equal(t, AlgorithmEd25519, c.read("nkey/operator/op1/account/acc1/user/u1")["algorithm"])
	assert.Contains(t, c.accountClaims("op1", "acc1").Revocations, newKey["id"])
}

func TestUserRotationKeepsExpiringCreds(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))
	user := map[string]interface{}{
		"algorithm": AlgorithmEd25519,
		"credsTTL":  3600,
	}
	c.ok("issue/operator/op1/account/acc1/user/u1", user)
	c.ok("issue/operator/op1/account/acc1/user/u2", alg(AlgorithmEd25519))
	u1ID := c.read("nkey/operator/op1/account/acc1/user/u1")["id"]
	u2ID := c.read("nkey/operator/op1/account/acc1/user/u2")["id"]

	user["algorithm"] = AlgorithmMLDSA44
	c.ok("issue/operator/op1/account/acc1/user/u1", user)
	// u2's creds were issued without expiry, so adding credsTTL now does not spare them
	c.ok("issue/operator/op1/account/acc1/user/u2", user)

	revocations := c.accountClaims("op1", "acc1").Revocations
	assert.NotContains(t, revocations, u1ID)
	assert.Contains(t, revocations, u2ID)

	// deleting the user still revokes the key its unexpired creds are signed with
	u1NewID := c.read("nkey/operator/op1/account/acc1/user/u1")["id"]
	c.delete("issue/operator/op1/account/acc1/user/u1")
	revocations = c.accountClaims("op1", "acc1").Revocations
	assert.Contains(t, revocations, u1ID)
	assert.Contains(t, revocations, u1NewID)
}

func TestUserRotationRevokesEarlierCredsWithoutExpiry(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))
	c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmEd25519))
	oldID := c.read("nkey/operator/op1/account/acc1/user/u1")["id"]
	user := map[string]interface{}{
		"algorithm": AlgorithmEd25519,
		"credsTTL":  3600,
	}
	c.ok("issue/operator/op1/account/acc1/user/u1", user)

	user["algorithm"] = AlgorithmMLDSA44
	c.ok("issue/operator/op1/account/acc1/user/u1", user)
	assert.Contains(t, c.accountClaims("op1", "acc1").Revocations, oldID)

	// the new key never had creds without expiry
	newID := c.read("nkey/operator/op1/account/acc1/user/u1")["id"]
	user["algorithm"] = AlgorithmMLDSA65
	c.ok("issue/operator/op1/account/acc1/user/u1", user)
	assert.NotContains(t, c.accountClaims("op1", "acc1").Revocations, newID)
}

func TestUserRotationRevocationPublishedByPeriodic(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmMLDSA44))
	c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmEd25519))
	oldID := c.read("nkey/operator/op1/account/acc1/user/u1")["id"]

	// as when the refresh after the write fails
	_, _, err := storeUserIssue(context.Background(), c.s, IssueUserParameters{
		Operator:  "op1",
		Account:   "acc1",
		User:      "u1",
		Algorithm: AlgorithmMLDSA44,
	})
	require.NoError(t, err)
	assert.NotContains(t, c.accountClaims("op1", "acc1").Revocations, oldID)

	c.periodic()
	assert.Contains(t, c.accountClaims("op1", "acc1").Revocations, oldID)
}

func TestCredsWithoutExpiryWarn(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmEd25519))

	resp := c.request(logical.UpdateOperation, "issue/operator/op1/account/acc1/user/u1", alg(AlgorithmEd25519))
	require.NotNil(t, resp)
	assert.Equal(t, []string{"creds without expiry are deprecated, set credsTTL"}, resp.Warnings)

	resp = c.request(logical.UpdateOperation, "issue/operator/op1/account/acc1/user/u1", map[string]interface{}{
		"algorithm": AlgorithmEd25519,
		"credsTTL":  3600,
	})
	assert.Nil(t, resp)
}

func TestImportSeedCannotRotate(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmEd25519))
	seed := c.read("nkey/operator/op1")["seed"]

	msg := c.fails("issue/operator/op1", map[string]interface{}{
		"algorithm":  AlgorithmMLDSA44,
		"importSeed": seed,
	})
	assert.Contains(t, msg, "importSeed cannot be combined with an algorithm change")
}

func TestPushUserSignsWithRetiredSystemAccountKey(t *testing.T) {
	c := newTestClient(t)
	operator := map[string]interface{}{
		"algorithm":           AlgorithmEd25519,
		"createSystemAccount": true,
	}
	c.ok("issue/operator/op1", operator)
	operator["algorithm"] = AlgorithmMLDSA44
	c.ok("issue/operator/op1", operator)
	oldSysID := c.read("nkey/operator/op1/account/sys")["id"]
	sys := c.read("issue/operator/op1/account/sys")
	c.ok("issue/operator/op1/account/sys", map[string]interface{}{
		"algorithm": AlgorithmMLDSA44,
		"claims":    sys["claims"],
	})

	creds, err := signUserCreds(context.Background(), c.s, true, IssueUserParameters{
		Operator: "op1",
		Account:  DefaultSysAccountName,
		User:     DefaultPushUser,
	})
	require.NoError(t, err)
	uc, err := jwt.DecodeUserClaims(creds.jwt)
	require.NoError(t, err)
	assert.Equal(t, oldSysID, uc.Issuer, "servers learn the new system account JWT from this push")

	// the retired ed25519 key cannot sign an ML-DSA push user
	c.ok("issue/operator/op1/account/sys/user/default-push", alg(AlgorithmMLDSA44))
	creds, err = signUserCreds(context.Background(), c.s, true, IssueUserParameters{
		Operator: "op1",
		Account:  DefaultSysAccountName,
		User:     DefaultPushUser,
	})
	require.NoError(t, err)
	token, err := jwt.ParseUnverified(creds.jwt)
	require.NoError(t, err)
	assert.Equal(t, c.read("nkey/operator/op1/account/sys")["id"], token.Issuer())
}
