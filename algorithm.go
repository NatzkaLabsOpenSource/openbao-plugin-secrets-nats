package natsbackend

import (
	"context"
	"fmt"

	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/logical"

	"github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/claims/common"
)

// Key algorithms accepted in the algorithm field of issues and signing keys.
const (
	AlgorithmEd25519 = "ed25519"
	AlgorithmMLDSA44 = "mldsa44"
	AlgorithmMLDSA65 = "mldsa65"
	AlgorithmMLDSA87 = "mldsa87"
)

var algorithms = []struct {
	name string
	alg  nkeys.Alg
}{
	{AlgorithmEd25519, nkeys.AlgEd25519},
	{AlgorithmMLDSA44, nkeys.AlgMLDSA44},
	{AlgorithmMLDSA65, nkeys.AlgMLDSA65},
	{AlgorithmMLDSA87, nkeys.AlgMLDSA87},
}

func parseAlgorithm(name string) (nkeys.Alg, error) {
	for _, a := range algorithms {
		if a.name == name {
			return a.alg, nil
		}
	}
	return nkeys.AlgUnknown, fmt.Errorf(
		"unsupported algorithm %q, use one of: ed25519, mldsa44, mldsa65, mldsa87",
		name,
	)
}

func algorithmName(alg nkeys.Alg) string {
	for _, a := range algorithms {
		if a.alg == alg {
			return a.name
		}
	}
	return alg.String()
}

// storedAlgorithm returns name, or ed25519 for data stored before algorithms were recorded.
func storedAlgorithm(name string) string {
	if name == "" {
		return AlgorithmEd25519
	}
	return name
}

// canSign reports whether a key of algorithm signer may sign an entity or key of algorithm subject.
func canSign(signer, subject string) bool {
	s, _ := parseAlgorithm(storedAlgorithm(signer))
	t, _ := parseAlgorithm(storedAlgorithm(subject))
	return s.IsPostQuantum() || !t.IsPostQuantum()
}

// resolveAlgorithm returns the algorithm to store: the requested one on create, the stored one afterwards.
func resolveAlgorithm(requested, stored string, exists bool, what string) (string, error) {
	if !exists {
		if requested == "" {
			return "", fmt.Errorf("%s: algorithm is required", what)
		}
		if _, err := parseAlgorithm(requested); err != nil {
			return "", fmt.Errorf("%s: %w", what, err)
		}
		return requested, nil
	}
	stored = storedAlgorithm(stored)
	if requested != "" && requested != stored {
		return "", fmt.Errorf("%s: algorithm cannot be changed from %s to %s", what, stored, requested)
	}
	return stored, nil
}

// resolveSigningKeys returns requested with every algorithm resolved against the stored keys.
func resolveSigningKeys(requested, stored []common.SigningKey, owner string) ([]common.SigningKey, error) {
	seen := map[string]bool{}
	resolved := make([]common.SigningKey, 0, len(requested))
	for _, sk := range requested {
		if sk.Name == "" {
			return nil, fmt.Errorf("%s signing key: name is required", owner)
		}
		if seen[sk.Name] {
			return nil, fmt.Errorf("%s signing key %s is listed twice", owner, sk.Name)
		}
		seen[sk.Name] = true
		prev, exists := common.FindSigningKey(stored, sk.Name)
		alg, err := resolveAlgorithm(sk.Algorithm, prev.Algorithm, exists, owner+" signing key "+sk.Name)
		if err != nil {
			return nil, err
		}
		resolved = append(resolved, common.SigningKey{Name: sk.Name, Algorithm: alg})
	}
	return resolved, nil
}

// checkSigner fails when a key of algorithm signer cannot sign subject or one of its signing keys.
func checkSigner(signer, signerKind, algorithm, subject string, signingKeys []common.SigningKey) error {
	if !canSign(signer, algorithm) {
		return fmt.Errorf(
			"an %s %s key cannot sign an %s %s",
			storedAlgorithm(signer), signerKind, storedAlgorithm(algorithm), subject,
		)
	}
	for _, sk := range signingKeys {
		if !canSign(signer, sk.Algorithm) {
			return fmt.Errorf(
				"an %s %s key cannot sign an %s with %s signing key %s",
				storedAlgorithm(signer), signerKind, subject, storedAlgorithm(sk.Algorithm), sk.Name,
			)
		}
	}
	return nil
}

// checkStoredKey fails when a key already stored at path has another algorithm.
func checkStoredKey(ctx context.Context, storage logical.Storage, path string, algorithm string) error {
	nkey, err := readNkey(ctx, storage, path)
	if err != nil || nkey == nil {
		return err
	}
	kp, err := nkeys.FromSeed(nkey.Seed)
	if err != nil {
		return err
	}
	defer kp.Wipe()
	if name := algorithmName(kp.Algorithm()); name != storedAlgorithm(algorithm) {
		return fmt.Errorf("the key stored at %s is %s, not %s", path, name, storedAlgorithm(algorithm))
	}
	return nil
}

func createSeed(prefix nkeys.PrefixByte, algorithm string) ([]byte, error) {
	alg, err := parseAlgorithm(storedAlgorithm(algorithm))
	if err != nil {
		return nil, err
	}
	kp, err := nkeys.CreatePairWithAlg(prefix, alg)
	if err != nil {
		return nil, err
	}
	defer kp.Wipe()
	return kp.Seed()
}

// parseImportSeed returns the key pair of an imported seed after checking its role and algorithm.
func parseImportSeed(seed string, prefix nkeys.PrefixByte, algorithm string) (nkeys.KeyPair, error) {
	kp, err := nkeys.FromSeed([]byte(seed))
	if err != nil {
		return nil, fmt.Errorf("invalid importSeed: %w", err)
	}
	if err := nkeys.CompatibleKeyPair(kp, prefix); err != nil {
		kp.Wipe()
		return nil, fmt.Errorf("importSeed has the wrong role, expected %s", prefix)
	}
	if name := algorithmName(kp.Algorithm()); name != algorithm {
		kp.Wipe()
		return nil, fmt.Errorf("importSeed is an %s seed, not %s", name, algorithm)
	}
	return kp, nil
}

// checkImportedSeed fails unless the imported key is the stored one.
func checkImportedSeed(kp nkeys.KeyPair, stored *NKeyStorage, what string) error {
	id, err := kp.ID()
	if err != nil {
		return err
	}
	storedID, err := keyIDFromSeed(stored.Seed)
	if err != nil {
		return err
	}
	if id != storedID {
		return fmt.Errorf("importSeed does not match the %s's key", what)
	}
	return nil
}

func keyIDFromSeed(seed []byte) (string, error) {
	kp, err := nkeys.FromSeed(seed)
	if err != nil {
		return "", err
	}
	defer kp.Wipe()
	return kp.ID()
}
