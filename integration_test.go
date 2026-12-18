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

			accountClaims := map[string]interface{}{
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
			account := map[string]interface{}{
				"algorithm": tc.account,
				"claims":    map[string]interface{}{"account": accountClaims},
			}
			user := map[string]interface{}{
				"algorithm": tc.user,
				"claims": map[string]interface{}{
					"user": map[string]interface{}{
						"subs":    -1,
						"data":    -1,
						"payload": -1,
					},
				},
			}
			if tc.signingKeys {
				account["useSigningKey"] = "opsk"
				accountClaims["signingKeys"] = []map[string]interface{}{
					signingKey("ask", tc.user),
				}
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
			creds := []byte(c.read("creds/operator/op1/account/acc1/user/u1")["creds"].(string))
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
	sysID := c.read("issue/operator/op1/account/sys")["accountId"].(string)
	sysJWT := c.read("jwt/operator/op1/account/sys")["jwt"]
	operatorJWT := c.read("jwt/operator/op1")["jwt"]
	dir := t.TempDir()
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
	return resolverDir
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
