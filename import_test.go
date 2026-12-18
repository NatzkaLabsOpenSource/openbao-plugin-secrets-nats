package natsbackend

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestImportSeed(t *testing.T) {
	c := newTestClient(t)
	opSeed, _ := newSeed(t, nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	accSeed, _ := newSeed(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	userSeed, _ := newSeed(t, nkeys.PrefixByteUser, nkeys.AlgEd25519)

	msg := c.fails("issue/operator/op1", map[string]interface{}{
		"algorithm":  AlgorithmEd25519,
		"importSeed": opSeed,
	})
	assert.Contains(t, msg, "importSeed is an mldsa44 seed, not ed25519")

	msg = c.fails("issue/operator/op1", map[string]interface{}{
		"algorithm":  AlgorithmMLDSA44,
		"importSeed": accSeed,
	})
	assert.Contains(t, msg, "importSeed has the wrong role, expected operator")

	msg = c.fails("issue/operator/op1", map[string]interface{}{
		"algorithm":  AlgorithmMLDSA44,
		"importSeed": "SOnope",
	})
	assert.Contains(t, msg, "invalid importSeed")

	c.ok("issue/operator/op1", map[string]interface{}{
		"algorithm":  AlgorithmMLDSA44,
		"importSeed": opSeed,
	})
	assert.Equal(t, opSeed, c.read("nkey/operator/op1")["seed"])
	c.ok("issue/operator/op1", map[string]interface{}{"importSeed": opSeed})

	otherSeed, _ := newSeed(t, nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	msg = c.fails("issue/operator/op1", map[string]interface{}{"importSeed": otherSeed})
	assert.Contains(t, msg, "importSeed does not match the operator's key")

	msg = c.fails("issue/operator/op2", map[string]interface{}{
		"algorithm":  AlgorithmMLDSA44,
		"importSeed": opSeed,
	})
	assert.Contains(t, msg, "importSeed is already the key of operator op1")

	c.ok("issue/operator/op1/account/acc1", map[string]interface{}{
		"algorithm":  AlgorithmMLDSA44,
		"importSeed": accSeed,
	})
	assert.Equal(t, accSeed, c.read("nkey/operator/op1/account/acc1")["seed"])

	msg = c.fails("issue/operator/op1/account/acc2", map[string]interface{}{
		"algorithm":  AlgorithmMLDSA44,
		"importSeed": accSeed,
	})
	assert.Contains(t, msg, "already used by account acc1")

	c.ok("issue/operator/op1/account/acc2", alg(AlgorithmMLDSA44))
	c.ok("issue/operator/op1/account/acc1/user/u1", map[string]interface{}{
		"algorithm":  AlgorithmEd25519,
		"importSeed": userSeed,
	})
	assert.Equal(t, userSeed, c.read("nkey/operator/op1/account/acc1/user/u1")["seed"])

	msg = c.fails("issue/operator/op1/account/acc2/user/u1", map[string]interface{}{
		"algorithm":  AlgorithmEd25519,
		"importSeed": userSeed,
	})
	assert.Contains(t, msg, "importSeed is already the key of user u1 in account acc1")

	_, kp := c.userClaims("op1", "acc1", "u1")
	seed, _ := kp.Seed()
	assert.Equal(t, userSeed, string(seed))
}

func TestImportRotatedAccount(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", map[string]interface{}{
		"algorithm":           AlgorithmMLDSA44,
		"createSystemAccount": true,
	})

	// an account created with an ed25519 key and rotated to an ML-DSA key elsewhere keeps its original ID
	_, original := newSeed(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	accountID, _ := original.ID()
	rotatedSeed, rotated := newSeed(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	rotatedPub, _ := rotated.PublicKey()
	rotatedID, _ := rotated.ID()

	msg := c.fails("issue/operator/op1/account/acc1", map[string]interface{}{
		"algorithm": AlgorithmMLDSA44,
		"importId":  accountID,
	})
	assert.Contains(t, msg, "importId requires importSeed")

	msg = c.fails("issue/operator/op1/account/acc1", map[string]interface{}{
		"algorithm":  AlgorithmMLDSA44,
		"importSeed": rotatedSeed,
		"importId":   "Anope",
	})
	assert.Contains(t, msg, "is not an account ID")

	edSeed, _ := newSeed(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	msg = c.fails("issue/operator/op1/account/acc1", map[string]interface{}{
		"algorithm":  AlgorithmEd25519,
		"importSeed": edSeed,
		"importId":   accountID,
	})
	assert.Contains(t, msg, "an ed25519 account key can only be imported with its own ID")

	claims := accountClaimsWith(signingKey("ask", AlgorithmMLDSA44))
	imported := map[string]interface{}{
		"algorithm":  AlgorithmMLDSA44,
		"importSeed": rotatedSeed,
		"importId":   accountID,
		"claims":     claims,
	}
	c.ok("issue/operator/op1/account/acc1", imported)
	assert.Equal(t, accountID, c.read("issue/operator/op1/account/acc1")["accountId"])

	ac := c.accountClaims("op1", "acc1")
	assert.Equal(t, accountID, ac.Subject)
	assert.Equal(t, rotatedPub, ac.PublicKey)

	c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmMLDSA44))
	uc, _ := c.userClaims("op1", "acc1", "u1")
	assert.Equal(t, accountID, uc.IssuerAccount)
	assert.Equal(t, rotatedID, uc.Issuer)

	c.ok("issue/operator/op1/account/acc1/user/u2", map[string]interface{}{
		"algorithm":     AlgorithmMLDSA44,
		"useSigningKey": "ask",
	})
	uc, _ = c.userClaims("op1", "acc1", "u2")
	assert.Equal(t, accountID, uc.IssuerAccount)

	// re-applying the same import is a no-op
	c.ok("issue/operator/op1/account/acc1", imported)
	msg = c.fails("issue/operator/op1/account/acc1", map[string]interface{}{
		"importId": rotatedID,
		"claims":   claims,
	})
	assert.Contains(t, msg, "importId does not match the account's ID")

	otherSeed, _ := newSeed(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	msg = c.fails("issue/operator/op1/account/acc2", map[string]interface{}{
		"algorithm":  AlgorithmMLDSA44,
		"importSeed": otherSeed,
		"importId":   accountID,
	})
	assert.Contains(t, msg, "account ID "+accountID+" is already used by account acc1")
}

func TestImportSystemAccountID(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
	_, original := newSeed(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	accountID, _ := original.ID()
	rotatedSeed, _ := newSeed(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)

	c.ok("issue/operator/op1/account/sys", map[string]interface{}{
		"algorithm":  AlgorithmMLDSA44,
		"importSeed": rotatedSeed,
		"importId":   accountID,
	})
	assert.Equal(t, accountID, c.operatorClaims("op1").SystemAccount)
}

func TestImportSeedOfUserLeftFromDeletedAccount(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmEd25519))
	seed := c.read("nkey/operator/op1/account/acc1/user/u1")["seed"]
	c.delete("issue/operator/op1/account/acc1")

	c.ok("issue/operator/op1/account/acc2", alg(AlgorithmEd25519))
	msg := c.fails("issue/operator/op1/account/acc2/user/u2", map[string]interface{}{
		"algorithm":  AlgorithmEd25519,
		"importSeed": seed,
	})
	assert.Contains(t, msg, "importSeed is already the key of user u1 in account acc1")
}

// slowStorage delays writes so concurrent requests all pass their checks before the first write.
type slowStorage struct {
	logical.Storage
}

func (s slowStorage) Put(ctx context.Context, entry *logical.StorageEntry) error {
	time.Sleep(10 * time.Millisecond)
	return s.Storage.Put(ctx, entry)
}

func TestConcurrentOperatorImportsOfOneSeed(t *testing.T) {
	c := newTestClientOn(t, slowStorage{new(logical.InmemStorage)}, logical.TestSystemView())
	seed, _ := newSeed(t, nkeys.PrefixByteOperator, nkeys.AlgEd25519)

	var wg sync.WaitGroup
	var created atomic.Int32
	for i := range 8 {
		wg.Go(func() {
			resp, err := c.b.HandleRequest(context.Background(), &logical.Request{
				Operation: logical.UpdateOperation,
				Path:      fmt.Sprintf("issue/operator/op%d", i),
				Storage:   c.s,
				Data: map[string]interface{}{
					"algorithm":  AlgorithmEd25519,
					"importSeed": seed,
				},
			})
			if err == nil && (resp == nil || !resp.IsError()) {
				created.Add(1)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(1), created.Load())
}

func TestImportedKeyIsStoredWithItsIssue(t *testing.T) {
	ctx := context.Background()
	for name, storage := range storages(t) {
		t.Run(name, func(t *testing.T) {
			c := newTestClientOn(t, storage, logical.TestSystemView())
			c.ok("issue/operator/op1", alg(AlgorithmMLDSA44))
			_, original := newSeed(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519)
			accountID, _ := original.ID()
			accountSeed, _ := newSeed(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
			userSeed, _ := newSeed(t, nkeys.PrefixByteUser, nkeys.AlgMLDSA44)

			// requests that stop after storing the issue, before creating keys and JWTs
			_, _, _, err := storeAccountIssue(ctx, c.s, IssueAccountParameters{
				Operator:   "op1",
				Account:    "acc1",
				Algorithm:  AlgorithmMLDSA44,
				ImportSeed: accountSeed,
				ImportID:   accountID,
			})
			require.NoError(t, err)
			_, _, err = storeUserIssue(ctx, c.s, IssueUserParameters{
				Operator:   "op1",
				Account:    "acc1",
				User:       "u1",
				Algorithm:  AlgorithmMLDSA44,
				ImportSeed: userSeed,
			})
			require.NoError(t, err)

			require.NoError(t, c.b.periodicFunc(ctx, &logical.Request{Storage: c.s}))
			assert.Equal(t, accountSeed, c.read("nkey/operator/op1/account/acc1")["seed"])
			assert.Equal(t, accountID, c.read("issue/operator/op1/account/acc1")["accountId"])
			assert.Equal(t, userSeed, c.read("nkey/operator/op1/account/acc1/user/u1")["seed"])
			assert.Equal(t, accountID, c.accountClaims("op1", "acc1").Subject)
		})
	}
}
