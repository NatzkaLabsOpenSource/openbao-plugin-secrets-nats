package resolver

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/rs/zerolog/log"
)

// TLSConfig holds TLS configuration for connecting to a TLS-enabled NATS server.
type TLSConfig struct {
	// CACert is a PEM-encoded CA certificate used to verify the server's certificate.
	CACert string
	// ClientCert is a PEM-encoded client certificate for mTLS (optional).
	ClientCert string
	// ClientKey is a PEM-encoded client private key for mTLS (optional).
	ClientKey string
	// TLSFirst enables TLS handshake before any NATS protocol exchange (handshake_first mode).
	TLSFirst bool
}

func (r *Resolver) CloseConnection() {
	if r != nil {
		if r.nc != nil {
			r.nc.Close()
		}
	}
}

func isNatsUrl(url string) bool {
	url = strings.ToLower(strings.TrimSpace(url))
	return strings.HasPrefix(url, "nats://") || strings.HasPrefix(url, ",nats://") ||
		strings.HasPrefix(url, "tls://") || strings.HasPrefix(url, ",tls://")
}

func createConnection(url string, userJWT []byte, userKp nkeys.KeyPair, tlsCfg *TLSConfig) (*nats.Conn, error) {
	if !isValidURL(url) {
		return nil, fmt.Errorf("invalid url: %s", url)
	}

	if !isNatsUrl(url) {
		return nil, fmt.Errorf("invalid url: %s, only nats:// and tls:// urls are supported", url)
	}

	tlsOpts, err := tlsOptions(tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("invalid tls configuration: %w", err)
	}

	jwtHandler := func() (string, error) {
		return string(userJWT), nil
	}
	opts := append(tlsOpts, nats.UserJWT(jwtHandler, signNonce(userKp)))
	return nats.Connect(url, createDefaultToolOptions("nsc_push", opts...)...)
}

// signNonce signs the server's nonce; nats-server verifies ML-DSA nonce signatures with a FIPS 204 context.
func signNonce(kp nkeys.KeyPair) nats.SignatureHandler {
	return func(nonce []byte) ([]byte, error) {
		if kp.Algorithm().IsPostQuantum() {
			return kp.SignWithContext(nonce, nkeys.ContextClientAuthNonceV1)
		}
		return kp.Sign(nonce)
	}
}

func createDefaultToolOptions(name string, o ...nats.Option) []nats.Option {
	connectTimeout := 5 * time.Second
	totalWait := 10 * time.Minute
	reconnectDelay := 2 * time.Second

	opts := []nats.Option{nats.Name(name)}
	opts = append(opts, nats.Timeout(connectTimeout))
	opts = append(opts, nats.ReconnectWait(reconnectDelay))
	opts = append(opts, nats.MaxReconnects(int(totalWait/reconnectDelay)))
	opts = append(opts, nats.DisconnectErrHandler(func(nc *nats.Conn, err error) {
		if err != nil {
			log.Error().Msgf("Disconnected: error: %v\n", err)
		}
		if nc.Status() == nats.CLOSED {
			return
		}
		log.Info().Msgf("Disconnected: will attempt reconnects for %.0fm", totalWait.Minutes())
	}))
	opts = append(opts, nats.ReconnectHandler(func(nc *nats.Conn) {
		log.Info().Msgf("Reconnected [%s]", nc.ConnectedUrl())
	}))
	opts = append(opts, nats.ClosedHandler(func(nc *nats.Conn) {
		if nc.Status() == nats.CLOSED {
			return
		}
		log.Info().Msgf("Exiting, no servers available, or connection closed")
	}))
	opts = append(opts, o...)
	return opts
}

// tlsOptions builds NATS TLS options from the provided TLSConfig.
//
// Every field is optional and independent. Without a CA certificate the system
// trust store is used; with no field set no TLS option is added and nats.go
// still upgrades to TLS when the URL scheme is tls:// or the server requires it.
// Malformed PEM input is an error instead of being silently dropped.
func tlsOptions(cfg *TLSConfig) ([]nats.Option, error) {
	if cfg == nil {
		return nil, nil
	}

	var opts []nats.Option

	if cfg.CACert != "" || cfg.ClientCert != "" || cfg.ClientKey != "" {
		tc := &tls.Config{}

		if cfg.CACert != "" {
			certPool := x509.NewCertPool()
			if !certPool.AppendCertsFromPEM([]byte(cfg.CACert)) {
				return nil, errors.New("tlsCaCert does not contain a valid PEM certificate")
			}
			tc.RootCAs = certPool
		}

		if cfg.ClientCert != "" || cfg.ClientKey != "" {
			if cfg.ClientCert == "" || cfg.ClientKey == "" {
				return nil, errors.New("tlsClientCert and tlsClientKey must be set together")
			}
			cert, err := tls.X509KeyPair([]byte(cfg.ClientCert), []byte(cfg.ClientKey))
			if err != nil {
				return nil, fmt.Errorf("cannot parse tlsClientCert/tlsClientKey: %w", err)
			}
			tc.Certificates = []tls.Certificate{cert}
		}

		opts = append(opts, nats.Secure(tc))
	}

	if cfg.TLSFirst {
		opts = append(opts, nats.TLSHandshakeFirst())
	}

	return opts, nil
}

func isValidURL(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}

	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	supported := []string{"http", "https", "nats", "tls"}

	ok := false
	for _, v := range supported {
		if scheme == v {
			ok = true
			break
		}
	}
	return ok
}
