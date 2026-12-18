package natsbackend

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/claims/common"
)

// makeLegacy rewrites every stored issue into the format written before algorithms were stored.
func makeLegacy(t *testing.T, s logical.Storage, prefix string) {
	ctx := context.Background()
	keys, err := s.List(ctx, prefix)
	require.NoError(t, err)
	for _, k := range keys {
		if strings.HasSuffix(k, "/") {
			makeLegacy(t, s, prefix+k)
			continue
		}
		entry, err := s.Get(ctx, prefix+k)
		require.NoError(t, err)
		var issue map[string]interface{}
		require.NoError(t, json.Unmarshal(entry.Value, &issue))
		delete(issue, "algorithm")
		claims, _ := issue["claims"].(map[string]interface{})
		for _, kind := range []string{"operator", "account"} {
			c, _ := claims[kind].(map[string]interface{})
			keys, _ := c["signingKeys"].([]interface{})
			for i, sk := range keys {
				keys[i] = sk.(map[string]interface{})["name"]
			}
		}
		value, err := json.Marshal(issue)
		require.NoError(t, err)
		entry = &logical.StorageEntry{
			Key:   prefix + k,
			Value: value,
		}
		require.NoError(t, s.Put(ctx, entry))
	}
}

func TestMigrateStorage(t *testing.T) {
	ctx := context.Background()
	c := newTestClient(t)
	c.ok("issue/operator/op1", map[string]interface{}{
		"algorithm":           AlgorithmEd25519,
		"createSystemAccount": true,
		"claims":              operatorClaimsWith(signingKeys("opsk")...),
	})
	c.ok("issue/operator/op1/account/acc1", map[string]interface{}{
		"algorithm":     AlgorithmEd25519,
		"useSigningKey": "opsk",
		"claims":        accountClaimsWith(signingKeys("ask")...),
	})
	c.ok("issue/operator/op1/account/acc1/user/u1", map[string]interface{}{
		"algorithm":     AlgorithmEd25519,
		"useSigningKey": "ask",
	})
	c.ok("issue/operator/op1/account/acc2", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc2/user/orphan", alg(AlgorithmEd25519))
	acc1ID := c.read("nkey/operator/op1/account/acc1")["id"]
	c.delete("issue/operator/op1/account/acc2")

	makeLegacy(t, c.s, "issue/")
	legacy, err := readAccountIssue(ctx, c.s, IssueAccountParameters{
		Operator: "op1",
		Account:  "acc1",
	})
	require.NoError(t, err)
	require.Empty(t, legacy.Algorithm)
	require.Equal(t, []common.SigningKey{{Name: "ask"}}, legacy.Claims.SigningKeys)

	for range 2 {
		require.NoError(t, c.b.Initialize(ctx, &logical.InitializationRequest{Storage: c.s}))

		op, err := readOperatorIssue(ctx, c.s, IssueOperatorParameters{Operator: "op1"})
		require.NoError(t, err)
		assert.Equal(t, AlgorithmEd25519, op.Algorithm)
		assert.Equal(t, []common.SigningKey{{Name: "opsk", Algorithm: AlgorithmEd25519}}, op.Claims.SigningKeys)

		acc, err := readAccountIssue(ctx, c.s, IssueAccountParameters{
			Operator: "op1",
			Account:  "acc1",
		})
		require.NoError(t, err)
		assert.Equal(t, AlgorithmEd25519, acc.Algorithm)
		assert.Equal(t, acc1ID, c.read("issue/operator/op1/account/acc1")["accountId"])
		assert.Equal(t, []common.SigningKey{{Name: "ask", Algorithm: AlgorithmEd25519}}, acc.Claims.SigningKeys)

		for _, account := range []string{"acc1", "acc2", DefaultSysAccountName} {
			users, err := listNames(ctx, c.s, getUserIssuePath("op1", account, ""))
			require.NoError(t, err)
			for _, user := range users {
				u, err := readUserIssue(ctx, c.s, IssueUserParameters{
					Operator: "op1",
					Account:  account,
					User:     user,
				})
				require.NoError(t, err)
				assert.Equal(t, AlgorithmEd25519, u.Algorithm, "%s/%s", account, user)
			}
		}

		version, err := getFromStorage[storedVersion](ctx, c.s, storageVersionPath)
		require.NoError(t, err)
		assert.Equal(t, storageVersion, version.Version)
	}

	// migrated issues keep working when automation re-sends them without an algorithm
	c.ok("issue/operator/op1/account/acc1", map[string]interface{}{
		"useSigningKey": "opsk",
		"claims": map[string]interface{}{
			"account": map[string]interface{}{"signingKeys": []string{"ask"}},
		},
	})
	uc, _ := c.userClaims("op1", "acc1", "u1")
	assert.Equal(t, acc1ID, uc.IssuerAccount)
}

func TestMigrateStorageSkipsCurrentVersion(t *testing.T) {
	ctx := context.Background()
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmEd25519))
	require.NoError(t, storeInStorage(ctx, c.s, storageVersionPath, &storedVersion{Version: storageVersion}))
	makeLegacy(t, c.s, "issue/")

	require.NoError(t, c.b.Initialize(ctx, &logical.InitializationRequest{Storage: c.s}))
	op, err := readOperatorIssue(ctx, c.s, IssueOperatorParameters{Operator: "op1"})
	require.NoError(t, err)
	assert.Empty(t, op.Algorithm)
}

func TestMigrateStorageSkipsUnreadableIssues(t *testing.T) {
	ctx := context.Background()
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc1", alg(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmEd25519))
	makeLegacy(t, c.s, "issue/")
	corrupt := &logical.StorageEntry{
		Key:   getAccountIssuePath("op1", "acc1"),
		Value: []byte("{"),
	}
	require.NoError(t, c.s.Put(ctx, corrupt))

	require.NoError(t, c.b.Initialize(ctx, &logical.InitializationRequest{Storage: c.s}))
	op, err := readOperatorIssue(ctx, c.s, IssueOperatorParameters{Operator: "op1"})
	require.NoError(t, err)
	assert.Equal(t, AlgorithmEd25519, op.Algorithm)
	u, err := readUserIssue(ctx, c.s, IssueUserParameters{
		Operator: "op1",
		Account:  "acc1",
		User:     "u1",
	})
	require.NoError(t, err)
	assert.Equal(t, AlgorithmEd25519, u.Algorithm)
	version, err := getFromStorage[storedVersion](ctx, c.s, storageVersionPath)
	require.NoError(t, err)
	assert.Equal(t, storageVersion, version.Version)
}

func TestMigrateStorageTransactional(t *testing.T) {
	ctx := context.Background()
	c := newTestClientOn(t, transactionalStorage(t), logical.TestSystemView())
	c.ok("issue/operator/op1", map[string]interface{}{
		"algorithm": AlgorithmEd25519,
		"claims":    operatorClaimsWith(signingKeys("opsk")...),
	})
	makeLegacy(t, c.s, "issue/")

	require.NoError(t, c.b.Initialize(ctx, &logical.InitializationRequest{Storage: c.s}))
	op, err := readOperatorIssue(ctx, c.s, IssueOperatorParameters{Operator: "op1"})
	require.NoError(t, err)
	assert.Equal(t, AlgorithmEd25519, op.Algorithm)
	assert.Equal(t, []common.SigningKey{{Name: "opsk", Algorithm: AlgorithmEd25519}}, op.Claims.SigningKeys)
}

func TestMigrateStorageSkippedOnStandby(t *testing.T) {
	ctx := context.Background()
	c := newTestClient(t)
	c.ok("issue/operator/op1", alg(AlgorithmEd25519))
	makeLegacy(t, c.s, "issue/")

	standby := newTestClientOn(t, c.s, &logical.StaticSystemView{
		ReplicationStateVal: consts.ReplicationPerformanceStandby,
	})
	require.NoError(t, standby.b.Initialize(ctx, &logical.InitializationRequest{Storage: c.s}))

	version, err := getFromStorage[storedVersion](ctx, c.s, storageVersionPath)
	require.NoError(t, err)
	assert.Nil(t, version)
	op, err := readOperatorIssue(ctx, c.s, IssueOperatorParameters{Operator: "op1"})
	require.NoError(t, err)
	assert.Empty(t, op.Algorithm)
}
