package natsbackend

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNatsServerIntegration(t *testing.T) {
	cases := []struct {
		name          string
		operator      string
		account       string
		user          string
		importRotated bool
		signingKeys   bool
	}{
		{
			name:     "ed25519",
			operator: AlgorithmEd25519,
			account:  AlgorithmEd25519,
			user:     AlgorithmEd25519,
		},
		{
			name:     "mldsa44 with ed25519 user",
			operator: AlgorithmMLDSA44,
			account:  AlgorithmMLDSA44,
			user:     AlgorithmEd25519,
		},
		{
			name:     "mldsa44 operator with ed25519 account",
			operator: AlgorithmMLDSA44,
			account:  AlgorithmEd25519,
			user:     AlgorithmEd25519,
		},
		{
			name:     "mldsa44",
			operator: AlgorithmMLDSA44,
			account:  AlgorithmMLDSA44,
			user:     AlgorithmMLDSA44,
		},
		{
			name:     "mldsa87",
			operator: AlgorithmMLDSA87,
			account:  AlgorithmMLDSA87,
			user:     AlgorithmMLDSA87,
		},
		{
			name:          "imported rotated account",
			operator:      AlgorithmMLDSA44,
			account:       AlgorithmMLDSA44,
			user:          AlgorithmMLDSA44,
			importRotated: true,
		},
		{
			name:        "mldsa44 signing keys with ed25519 user",
			operator:    AlgorithmMLDSA44,
			account:     AlgorithmMLDSA44,
			user:        AlgorithmEd25519,
			signingKeys: true,
		},
		{
			name:        "mldsa44 signing keys",
			operator:    AlgorithmMLDSA44,
			account:     AlgorithmMLDSA44,
			user:        AlgorithmMLDSA44,
			signingKeys: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newTestClient(t)
			url := fmt.Sprintf("nats://127.0.0.1:%d", freePort(t))

			operatorClaims := map[string]interface{}{"accountServerUrl": url}
			if tc.signingKeys {
				operatorClaims["signingKeys"] = []map[string]interface{}{
					signingKey("opsk", tc.operator),
				}
			}
			c.ok("issue/operator/op1", map[string]interface{}{
				"algorithm":           tc.operator,
				"createSystemAccount": true,
				"syncAccountServer":   true,
				"claims":              map[string]interface{}{"operator": operatorClaims},
			})
			dir := startNatsServer(t, c, url)

			var accountSigningKeys []map[string]interface{}
			if tc.signingKeys {
				accountSigningKeys = append(accountSigningKeys, signingKey("ask", tc.user))
			}
			account := unlimitedAccount(tc.account, accountSigningKeys...)
			user := unlimitedUser(tc.user)
			if tc.signingKeys {
				account["useSigningKey"] = "opsk"
				user["useSigningKey"] = "ask"
			}
			if tc.importRotated {
				_, original := newSeed(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519)
				account["importId"], _ = original.ID()
				account["importSeed"], _ = newSeed(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
			}

			c.ok("issue/operator/op1/account/acc1", account)
			accountID := c.read("issue/operator/op1/account/acc1")["accountId"].(string)
			if tc.importRotated {
				assert.Equal(t, account["importId"], accountID)
			}
			accountJWT := filepath.Join(dir, accountID+".jwt")
			require.FileExists(t, accountJWT, "account was not pushed")

			c.ok("issue/operator/op1/account/acc1/user/u1", user)
			creds := c.creds("acc1", "u1")
			nc, err := connectWithCreds(url, creds)
			require.NoError(t, err)
			sub, err := nc.SubscribeSync("test")
			require.NoError(t, err)
			require.NoError(t, nc.Publish("test", []byte("hello")))
			msg, err := sub.NextMsg(2 * time.Second)
			require.NoError(t, err)
			assert.Equal(t, "hello", string(msg.Data))
			nc.Close()

			if tc.user == AlgorithmEd25519 {
				nc, err := nats.Connect(url, nats.UserCredentialBytes(creds), nats.MaxReconnects(0))
				require.NoError(t, err, "nats.go creds helpers sign ed25519 nonces")
				nc.Close()
			}

			c.delete("issue/operator/op1/account/acc1/user/u1")
			_, err = connectWithCreds(url, creds)
			assert.ErrorContains(t, err, "Authorization Violation", "revoked user could connect")

			c.delete("issue/operator/op1/account/acc1")
			assert.NoFileExists(t, accountJWT, "account was not deleted from the server")
		})
	}
}

func TestNatsServerMigration(t *testing.T) {
	t.Parallel()
	c := newTestClient(t)
	url := fmt.Sprintf("nats://127.0.0.1:%d", freePort(t))
	dir := t.TempDir()
	resolverDir := filepath.Join(dir, "jwt")

	operatorClaims := map[string]interface{}{
		"accountServerUrl": url,
		"signingKeys": []map[string]interface{}{
			signingKey("opsk1", AlgorithmEd25519),
		},
	}
	operator := map[string]interface{}{
		"algorithm":           AlgorithmEd25519,
		"createSystemAccount": true,
		"syncAccountServer":   true,
		"claims":              map[string]interface{}{"operator": operatorClaims},
	}
	c.ok("issue/operator/op1", operator)
	srv := runNatsServer(t, c, url, dir)

	acc1 := unlimitedAccount(AlgorithmEd25519)
	c.ok("issue/operator/op1/account/acc1", acc1)
	acc2 := unlimitedAccount(AlgorithmEd25519, signingKey("ask1", AlgorithmEd25519))
	acc2["useSigningKey"] = "opsk1"
	c.ok("issue/operator/op1/account/acc2", acc2)
	u1 := unlimitedUser(AlgorithmEd25519)
	u1["credsTTL"] = 3600
	c.ok("issue/operator/op1/account/acc1/user/u1", u1)
	u2 := unlimitedUser(AlgorithmEd25519)
	u2["useSigningKey"] = "ask1"
	c.ok("issue/operator/op1/account/acc2/user/u2", u2)
	c.ok("issue/operator/op1/account/acc3", unlimitedAccount(AlgorithmEd25519))
	c.ok("issue/operator/op1/account/acc4", unlimitedAccount(AlgorithmEd25519))
	acc3JWT := filepath.Join(resolverDir, c.read("issue/operator/op1/account/acc3")["accountId"].(string)+".jwt")
	acc4JWT := filepath.Join(resolverDir, c.read("issue/operator/op1/account/acc4")["accountId"].(string)+".jwt")
	oldU1Creds := c.creds("acc1", "u1")
	oldU2Creds := c.creds("acc2", "u2")

	// the operator rotates while servers still run its old JWT
	operator["algorithm"] = AlgorithmMLDSA44
	operatorClaims["signingKeys"] = []map[string]interface{}{
		signingKey("opsk1", AlgorithmEd25519),
		signingKey("opsk2", AlgorithmMLDSA44),
	}
	c.ok("issue/operator/op1", operator)
	requirePushed(t, c, resolverDir, "acc1")
	requireConnects(t, url, oldU1Creds)
	requireConnects(t, url, oldU2Creds)
	c.delete("issue/operator/op1/account/acc3")
	assert.NoFileExists(t, acc3JWT)

	srv.Shutdown()
	srv = runNatsServer(t, c, url, dir)
	requireConnects(t, url, oldU1Creds)
	requireConnects(t, url, oldU2Creds)
	c.delete("issue/operator/op1/account/acc4")
	assert.NoFileExists(t, acc4JWT)

	// accounts rotate, or move to an ML-DSA operator signing key
	sys := c.read("issue/operator/op1/account/sys")
	c.ok("issue/operator/op1/account/sys", map[string]interface{}{
		"claims":         sys["claims"],
		"useSigningKey":  sys["useSigningKey"],
		"revocationsTTL": sys["revocationsTTL"],
		"algorithm":      AlgorithmMLDSA44,
	})
	requirePushed(t, c, resolverDir, "sys")
	acc1["algorithm"] = AlgorithmMLDSA44
	c.ok("issue/operator/op1/account/acc1", acc1)
	requirePushed(t, c, resolverDir, "acc1")
	acc2 = unlimitedAccount(
		AlgorithmMLDSA44,
		signingKey("ask1", AlgorithmEd25519),
		signingKey("ask2", AlgorithmMLDSA44),
	)
	acc2["useSigningKey"] = "opsk2"
	c.ok("issue/operator/op1/account/acc2", acc2)
	requirePushed(t, c, resolverDir, "acc2")
	requireConnects(t, url, oldU1Creds)
	requireConnects(t, url, oldU2Creds)
	requireConnects(t, url, c.creds("acc1", "u1"))

	// users move to the ML-DSA signing key, rotating revokes the old key
	u2["useSigningKey"] = "ask2"
	u2["algorithm"] = AlgorithmMLDSA44
	c.ok("issue/operator/op1/account/acc2/user/u2", u2)
	requireConnects(t, url, c.creds("acc2", "u2"))
	_, err := connectWithCreds(url, oldU2Creds)
	assert.ErrorContains(t, err, "Authorization Violation")

	// users with credsTTL keep their old creds until they expire
	u1["algorithm"] = AlgorithmMLDSA44
	c.ok("issue/operator/op1/account/acc1/user/u1", u1)
	requireConnects(t, url, oldU1Creds)
	requireConnects(t, url, c.creds("acc1", "u1"))

	// cleanup: the old signing keys are removed, the plugin drops the retired keys
	acc2 = unlimitedAccount(AlgorithmMLDSA44, signingKey("ask2", AlgorithmMLDSA44))
	acc2["useSigningKey"] = "opsk2"
	c.ok("issue/operator/op1/account/acc2", acc2)
	operatorClaims["signingKeys"] = []map[string]interface{}{
		signingKey("opsk2", AlgorithmMLDSA44),
	}
	c.ok("issue/operator/op1", operator)
	c.expireRetiredAccountKey("op1", "acc1")
	c.expireRetiredAccountKey("op1", "sys")
	c.periodic()
	assert.Nil(t, c.previousKey("issue/operator/op1"))
	assert.Nil(t, c.previousKey("issue/operator/op1/account/acc1"))
	assert.Nil(t, c.previousKey("issue/operator/op1/account/sys"))
	requirePushed(t, c, resolverDir, "sys")
	requirePushed(t, c, resolverDir, "acc1")
	_, err = connectWithCreds(url, oldU1Creds)
	assert.ErrorContains(t, err, "Authorization Violation", "creds signed by the dropped account key")

	srv.Shutdown()
	runNatsServer(t, c, url, dir)
	requireConnects(t, url, c.creds("acc1", "u1"))
	requireConnects(t, url, c.creds("acc2", "u2"))
	c.ok("issue/operator/op1/account/acc1", acc1)
	requirePushed(t, c, resolverDir, "acc1")
}

func unlimitedAccount(algorithm string, signingKeys ...map[string]interface{}) map[string]interface{} {
	claims := map[string]interface{}{
		"limits": map[string]interface{}{
			"subs":         -1,
			"conn":         -1,
			"leafNodeConn": -1,
			"data":         -1,
			"payload":      -1,
			"imports":      -1,
			"exports":      -1,
		},
	}
	if len(signingKeys) > 0 {
		claims["signingKeys"] = signingKeys
	}
	return map[string]interface{}{
		"algorithm": algorithm,
		"claims":    map[string]interface{}{"account": claims},
	}
}

func unlimitedUser(algorithm string) map[string]interface{} {
	return map[string]interface{}{
		"algorithm": algorithm,
		"claims": map[string]interface{}{
			"user": map[string]interface{}{
				"subs":    -1,
				"data":    -1,
				"payload": -1,
			},
		},
	}
}

func (c *testClient) creds(account, user string) []byte {
	c.t.Helper()
	return []byte(c.read("creds/operator/op1/account/" + account + "/user/" + user)["creds"].(string))
}

func requireConnects(t *testing.T, url string, creds []byte) {
	t.Helper()
	nc, err := connectWithCreds(url, creds)
	require.NoError(t, err)
	nc.Close()
}

// requirePushed checks that the server holds the account JWT the plugin signed last.
func requirePushed(t *testing.T, c *testClient, resolverDir string, account string) {
	t.Helper()
	accountID := c.read("issue/operator/op1/account/" + account)["accountId"].(string)
	stored, err := os.ReadFile(filepath.Join(resolverDir, accountID+".jwt"))
	require.NoError(t, err)
	assert.Equal(t, c.read("jwt/operator/op1/account/" + account)["jwt"], string(stored))
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

const natsServerConfig = `listen: %s
operator: %s
system_account: %s
resolver: {type: full, dir: %q, allow_delete: true}
resolver_preload: {%s: %s}
`

// startNatsServer runs a server trusting the plugin's operator and returns its resolver directory.
func startNatsServer(t *testing.T, c *testClient, url string) string {
	dir := t.TempDir()
	runNatsServer(t, c, url, dir)
	return filepath.Join(dir, "jwt")
}

// runNatsServer runs a server in dir with the plugin's current operator JWT.
func runNatsServer(t *testing.T, c *testClient, url string, dir string) *server.Server {
	sysID := c.read("issue/operator/op1/account/sys")["accountId"].(string)
	sysJWT := c.read("jwt/operator/op1/account/sys")["jwt"]
	operatorJWT := c.read("jwt/operator/op1")["jwt"]
	resolverDir := filepath.Join(dir, "jwt")
	listen := strings.TrimPrefix(url, "nats://")

	config := fmt.Sprintf(natsServerConfig, listen, operatorJWT, sysID, resolverDir, sysID, sysJWT)
	conf := filepath.Join(dir, "server.conf")
	require.NoError(t, os.WriteFile(conf, []byte(config), 0o600))

	opts, err := server.ProcessConfigFile(conf)
	require.NoError(t, err)
	opts.NoLog = true
	opts.NoSigs = true
	s, err := server.NewServer(opts)
	require.NoError(t, err)
	go s.Start()
	t.Cleanup(s.Shutdown)
	require.True(t, s.ReadyForConnections(5*time.Second))
	return s
}

// connectWithCreds signs the nonce with the client auth context that ML-DSA users need, which nats.go does not do yet.
func connectWithCreds(url string, creds []byte) (*nats.Conn, error) {
	token, err := jwt.ParseDecoratedJWT(creds)
	if err != nil {
		return nil, err
	}
	kp, err := jwt.ParseDecoratedNKey(creds)
	if err != nil {
		return nil, err
	}
	userJWT := func() (string, error) {
		return token, nil
	}
	sign := func(nonce []byte) ([]byte, error) {
		if kp.Algorithm().IsPostQuantum() {
			return kp.SignWithContext(nonce, nkeys.ContextClientAuthNonceV1)
		}
		return kp.Sign(nonce)
	}
	return nats.Connect(url, nats.UserJWT(userJWT, sign), nats.MaxReconnects(0))
}
