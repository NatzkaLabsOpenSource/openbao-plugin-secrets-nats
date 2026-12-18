package natsbackend

import (
	"context"
	"regexp"

	"github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/stm"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/rs/zerolog/log"

	"github.com/nats-io/nkeys"
)

// NKeyStorage represents an nkey stored in the backend.
type NKeyStorage struct {
	Seed []byte `json:"seed,omitempty"`
	// AccountID is set on an account key that is not its account's own ID, as for an imported rotated account.
	AccountID string `json:"accountId,omitempty"`
}

// NkeyParameters represents the parameters for a Nkey operation
type NkeyParameters struct {
	Operator string `json:"operator,omitempty"`
	Account  string `json:"account,omitempty"`
	Signing  string `json:"signing,omitempty"`
	User     string `json:"user,omitempty"`
}

func nkeyParams(data *framework.FieldData) NkeyParameters {
	return NkeyParameters{
		Operator: get[string](data, "operator"),
		Account:  get[string](data, "account"),
		Signing:  get[string](data, "signing"),
		User:     get[string](data, "user"),
	}
}

// NkeyData represents the the data returned by a Nkey operation
type NkeyData struct {
	Algorithm  string `json:"algorithm,omitempty"`
	ID         string `json:"id,omitempty"`
	PublicKey  string `json:"publicKey,omitempty"`
	PrivateKey string `json:"privateKey,omitempty"`
	Seed       string `json:"seed,omitempty"`
}

// pathNkey extends the Vault API with a `/nkey/<category>`
// endpoint for the natsBackend.
func pathNkey(b *NatsBackend) []*framework.Path {
	paths := []*framework.Path{}
	paths = append(paths, pathOperatorNkey(b)...)
	paths = append(paths, pathOperatorSigningNkey(b)...)
	paths = append(paths, pathAccountNkey(b)...)
	paths = append(paths, pathAccountSigningNkey(b)...)
	paths = append(paths, pathUserNkey(b)...)
	return paths
}

func readNkey(ctx context.Context, storage logical.Storage, path string) (*NKeyStorage, error) {
	return getFromStorage[NKeyStorage](ctx, storage, path)
}

func deleteNkey(ctx context.Context, storage logical.Storage, path string) error {
	return deleteFromStorage(ctx, storage, path)
}

func toNkeyData(nkey *NKeyStorage) (*NkeyData, error) {
	// convert seed into public/private key data structure
	keypair, err := nkeys.FromSeed(nkey.Seed)
	if err != nil {
		return nil, err
	}

	defer keypair.Wipe()

	pub, err := keypair.PublicKey()
	if err != nil {
		return nil, err
	}

	id, err := keypair.ID()
	if err != nil {
		return nil, err
	}

	private, err := keypair.PrivateKey()
	if err != nil {
		return nil, err
	}

	// create response
	d := &NkeyData{
		Algorithm:  algorithmName(keypair.Algorithm()),
		ID:         id,
		Seed:       string(nkey.Seed),
		PublicKey:  pub,
		PrivateKey: string(private),
	}
	return d, nil
}

func createResponseNkeyData(nkey *NKeyStorage) (*logical.Response, error) {

	d, err := toNkeyData(nkey)
	if err != nil {
		return nil, err
	}

	rval := map[string]interface{}{}
	err = stm.StructToMap(d, &rval)
	if err != nil {
		return nil, err
	}

	resp := &logical.Response{
		Data: rval,
	}
	return resp, nil
}

// addNkey stores a new key of algorithm unless a key is already stored at path.
func addNkey(ctx context.Context, storage logical.Storage, path string, prefix nkeys.PrefixByte, algorithm string) (bool, error) {
	stored, err := getFromStorage[NKeyStorage](ctx, storage, path)
	if err != nil || stored != nil {
		return false, err
	}

	log.Info().Msg("nkey does not exist. creating new one")
	seed, err := createSeed(prefix, algorithm)
	if err != nil {
		return false, err
	}
	return true, storeInStorage(ctx, storage, path, &NKeyStorage{Seed: seed})
}

// storeIssueWithKey stores an issue together with the key imported for it.
func storeIssueWithKey[T any](ctx context.Context, storage logical.Storage, path string, issue *T, keyPath string, imported *NKeyStorage) error {
	return logical.WithTransaction(ctx, storage, func(s logical.Storage) error {
		// without transactions, a key without its issue is recoverable, an issue without its imported key is not
		if imported != nil {
			if err := storeInStorage(ctx, s, keyPath, imported); err != nil {
				return err
			}
		}
		return storeInStorage(ctx, s, path, issue)
	})
}

func listNkeys(ctx context.Context, storage logical.Storage, path string) ([]string, error) {
	l, err := storage.List(ctx, path)
	if err != nil {
		return nil, err
	}
	var sorted []string
	re := regexp.MustCompile(`\/`)
	for _, v := range l {
		if !re.Match([]byte(v)) {
			sorted = append(sorted, v)
		}
	}
	return sorted, nil
}
