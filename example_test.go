package natsbackend

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExampleFiles(t *testing.T) {
	c := newTestClient(t)
	for _, step := range []struct{ path, file string }{
		{"issue/operator/myop", "example/operator/operator.json"},
		{"issue/operator/myop/account/sys", "example/sysaccount/sysaccount.json"},
		{"issue/operator/myop/account/sys/user/default-push", "example/sysaccount/default-push.json"},
		{"issue/operator/myop/account/myaccount", "example/account/myaccount.json"},
		{"issue/operator/myop/account/myaccount/user/user", "example/account/myuser.json"},
		{"issue/operator/tlsop", "example/operator/operator-tls.json"},
	} {
		raw, err := os.ReadFile(step.file)
		require.NoError(t, err)
		var data map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &data))
		c.ok(step.path, data)
	}
	c.userClaims("myop", "myaccount", "user")
}
