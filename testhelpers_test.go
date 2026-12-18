package natsbackend

import (
	"context"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/openbao/openbao/sdk/v2/physical/inmem"
	"github.com/stretchr/testify/require"
)

// validSeed fails unless seed is a seed for role prefix.
func validSeed(seed []byte, prefix nkeys.PrefixByte) error {
	kp, err := nkeys.FromSeed(seed)
	if err != nil {
		return err
	}
	defer kp.Wipe()
	return nkeys.CompatibleKeyPair(kp, prefix)
}

func signingKey(name, algorithm string) map[string]interface{} {
	return map[string]interface{}{
		"name":      name,
		"algorithm": algorithm,
	}
}

// signingKeys returns ed25519 signing keys as sent in issue claims.
func signingKeys(names ...string) []map[string]interface{} {
	keys := make([]map[string]interface{}, 0, len(names))
	for _, name := range names {
		keys = append(keys, signingKey(name, AlgorithmEd25519))
	}
	return keys
}

func operatorClaimsWith(keys ...map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"operator": map[string]interface{}{"signingKeys": keys},
	}
}

func accountClaimsWith(keys ...map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"account": map[string]interface{}{"signingKeys": keys},
	}
}

type testClient struct {
	t *testing.T
	b *NatsBackend
	s logical.Storage
}

func newTestClient(t *testing.T) *testClient {
	b, s := getTestBackend(t)
	return &testClient{t: t, b: b, s: s}
}

// newTestClientOn returns a client for a backend on storage with system view system.
func newTestClientOn(t *testing.T, storage logical.Storage, system logical.SystemView) *testClient {
	config := logical.TestBackendConfig()
	config.StorageView = storage
	config.Logger = hclog.NewNullLogger()
	config.System = system
	b, err := Factory(context.Background(), config)
	require.NoError(t, err)
	return &testClient{t: t, b: b.(*NatsBackend), s: storage}
}

func transactionalStorage(t *testing.T) logical.Storage {
	backend, err := inmem.NewInmem(nil, hclog.NewNullLogger())
	require.NoError(t, err)
	return logical.NewLogicalStorage(backend)
}

// storages returns in-memory storage without and with transactions.
func storages(t *testing.T) map[string]logical.Storage {
	return map[string]logical.Storage{
		"plain":         new(logical.InmemStorage),
		"transactional": transactionalStorage(t),
	}
}

func (c *testClient) request(op logical.Operation, path string, data map[string]interface{}) *logical.Response {
	c.t.Helper()
	resp, err := c.b.HandleRequest(context.Background(), &logical.Request{
		Operation: op,
		Path:      path,
		Storage:   c.s,
		Data:      data,
	})
	require.NoError(c.t, err)
	return resp
}

// ok writes data to path and requires success.
func (c *testClient) ok(path string, data map[string]interface{}) {
	c.t.Helper()
	resp := c.request(logical.UpdateOperation, path, data)
	require.False(c.t, resp != nil && resp.IsError(), "%s: %v", path, resp)
}

// fails writes data to path, requires an error response and returns its message.
func (c *testClient) fails(path string, data map[string]interface{}) string {
	c.t.Helper()
	resp := c.request(logical.UpdateOperation, path, data)
	require.True(c.t, resp != nil && resp.IsError(), "%s: expected an error", path)
	return resp.Error().Error()
}

func (c *testClient) read(path string) map[string]interface{} {
	c.t.Helper()
	resp := c.request(logical.ReadOperation, path, nil)
	require.False(c.t, resp == nil || resp.IsError(), "%s: %v", path, resp)
	return resp.Data
}

func (c *testClient) delete(path string) {
	c.t.Helper()
	resp := c.request(logical.DeleteOperation, path, nil)
	require.False(c.t, resp != nil && resp.IsError(), "%s: %v", path, resp)
}

func (c *testClient) operatorClaims(operator string) *jwt.OperatorClaims {
	c.t.Helper()
	token := c.read("jwt/operator/" + operator)["jwt"].(string)
	oc, err := jwt.DecodeOperatorClaims(token)
	require.NoError(c.t, err)
	return oc
}

// accountClaims returns the account JWT after verifying it against its operator.
func (c *testClient) accountClaims(operator, account string) *jwt.AccountClaims {
	c.t.Helper()
	oc := c.operatorClaims(operator)
	token := c.read("jwt/operator/" + operator + "/account/" + account)["jwt"].(string)
	claims, err := jwt.DecodeWithResolver(token, oc.ResolveKey)
	require.NoError(c.t, err)
	ac := claims.(*jwt.AccountClaims)
	require.True(c.t, oc.DidSign(ac))
	return ac
}

// userClaims returns the JWT of freshly read creds after verifying it against its account.
func (c *testClient) userClaims(operator, account, user string) (*jwt.UserClaims, nkeys.KeyPair) {
	c.t.Helper()
	path := "creds/operator/" + operator + "/account/" + account + "/user/" + user
	creds := []byte(c.read(path)["creds"].(string))
	token, err := jwt.ParseDecoratedJWT(creds)
	require.NoError(c.t, err)
	ac := c.accountClaims(operator, account)
	claims, err := jwt.DecodeWithResolver(token, ac.ResolveKey)
	require.NoError(c.t, err)
	uc := claims.(*jwt.UserClaims)
	require.True(c.t, ac.DidSign(uc))
	kp, err := jwt.ParseDecoratedNKey(creds)
	require.NoError(c.t, err)
	return uc, kp
}

func newSeed(t *testing.T, prefix nkeys.PrefixByte, alg nkeys.Alg) (string, nkeys.KeyPair) {
	t.Helper()
	kp, err := nkeys.CreatePairWithAlg(prefix, alg)
	require.NoError(t, err)
	seed, err := kp.Seed()
	require.NoError(t, err)
	return string(seed), kp
}
