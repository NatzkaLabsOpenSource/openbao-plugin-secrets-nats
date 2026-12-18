package natsbackend

import (
	"context"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
)

func TestNkeyAndJWTPathsAreReadOnly(t *testing.T) {
	c := newTestClient(t)
	c.ok("issue/operator/op1", map[string]interface{}{
		"algorithm": AlgorithmMLDSA44,
		"claims":    operatorClaimsWith(signingKeys("opsk")...),
	})
	c.ok("issue/operator/op1/account/acc1", map[string]interface{}{
		"algorithm": AlgorithmEd25519,
		"claims":    accountClaimsWith(signingKeys("ask")...),
	})
	c.ok("issue/operator/op1/account/acc1/user/u1", alg(AlgorithmEd25519))

	nkeys := map[string]string{
		"nkey/operator/op1":                          AlgorithmMLDSA44,
		"nkey/operator/op1/signing/opsk":             AlgorithmEd25519,
		"nkey/operator/op1/account/acc1":             AlgorithmEd25519,
		"nkey/operator/op1/account/acc1/signing/ask": AlgorithmEd25519,
		"nkey/operator/op1/account/acc1/user/u1":     AlgorithmEd25519,
	}
	for path, algorithm := range nkeys {
		data := c.read(path)
		assert.Equal(t, algorithm, data["algorithm"], path)
		assert.NotEmpty(t, data["id"], path)
		assert.NotEmpty(t, data["seed"], path)
	}
	jwts := []string{
		"jwt/operator/op1",
		"jwt/operator/op1/account/acc1",
	}
	for _, path := range jwts {
		assert.NotEmpty(t, c.read(path)["jwt"], path)
	}

	writes := []logical.Operation{
		logical.CreateOperation,
		logical.UpdateOperation,
		logical.DeleteOperation,
	}
	paths := jwts
	for path := range nkeys {
		paths = append(paths, path)
	}
	for _, path := range paths {
		for _, op := range writes {
			_, err := c.b.HandleRequest(context.Background(), &logical.Request{
				Operation: op,
				Path:      path,
				Storage:   c.s,
				Data: map[string]interface{}{
					"seed": "x",
					"jwt":  "x",
				},
			})
			assert.ErrorIs(t, err, logical.ErrUnsupportedOperation, "%s %s", op, path)
		}
	}
	assert.NotEmpty(t, c.read("nkey/operator/op1")["seed"])

	lists := map[string][]string{
		"nkey/operator":                          {"op1"},
		"nkey/operator/op1/signing":              {"opsk"},
		"nkey/operator/op1/account":              {"acc1"},
		"nkey/operator/op1/account/acc1/signing": {"ask"},
		"nkey/operator/op1/account/acc1/user":    {"u1"},
		"jwt/operator":                           {"op1"},
		"jwt/operator/op1/account":               {"acc1"},
	}
	for path, keys := range lists {
		resp := c.request(logical.ListOperation, path, nil)
		assert.Equal(t, keys, resp.Data["keys"], path)
	}
}
