package natsbackend

import (
	"context"
	"fmt"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/helper/locksutil"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// RetiredKey is a key replaced by an algorithm change, kept trusted until it is dropped.
type RetiredKey struct {
	Seed      []byte `json:"seed"`
	RetiredAt int64  `json:"retiredAt"`
	// DropAt applies to account keys; an operator's retired key is dropped once no account is signed by it.
	DropAt int64 `json:"dropAt,omitempty"`
}

// PreviousKeyStatus describes a retired key in issue reads.
type PreviousKeyStatus struct {
	ID        string   `json:"id"`
	Algorithm string   `json:"algorithm"`
	RetiredAt int64    `json:"retiredAt"`
	DropAt    int64    `json:"dropAt,omitempty"`
	UsedBy    []string `json:"usedBy,omitempty"`
}

// resolveEntityAlgorithm is resolveAlgorithm for operators, accounts and users, whose key is rotated when the algorithm changes.
// Users sign nothing and may change to any algorithm; operators and accounts only from ed25519 to ML-DSA.
func resolveEntityAlgorithm(requested, stored string, exists bool, what string, signsNothing bool) (string, bool, error) {
	if !exists || requested == "" || requested == storedAlgorithm(stored) {
		algorithm, err := resolveAlgorithm(requested, stored, exists, what)
		return algorithm, false, err
	}
	alg, err := parseAlgorithm(requested)
	if err != nil {
		return "", false, fmt.Errorf("%s: %w", what, err)
	}
	if !signsNothing && (storedAlgorithm(stored) != AlgorithmEd25519 || !alg.IsPostQuantum()) {
		return "", false, fmt.Errorf("%s: algorithm can only be changed from ed25519 to mldsa44, mldsa65 or mldsa87", what)
	}
	return requested, true, nil
}

// rotatedKey returns the key stored at path replaced by a new key of algorithm, or nil when no key is stored yet.
func rotatedKey(ctx context.Context, storage logical.Storage, path string, prefix nkeys.PrefixByte, algorithm string) (*NKeyStorage, error) {
	stored, err := readNkey(ctx, storage, path)
	if err != nil || stored == nil {
		return nil, err
	}
	seed, err := createSeed(prefix, algorithm)
	if err != nil {
		return nil, err
	}
	return &NKeyStorage{
		Seed: seed,
		Previous: &RetiredKey{
			Seed:      stored.Seed,
			RetiredAt: time.Now().Unix(),
		},
	}, nil
}

func seedAlgorithm(seed []byte) (string, error) {
	kp, err := nkeys.FromSeed(seed)
	if err != nil {
		return "", err
	}
	defer kp.Wipe()
	return algorithmName(kp.Algorithm()), nil
}

func seedPublicKey(seed []byte) (string, error) {
	kp, err := nkeys.FromSeed(seed)
	if err != nil {
		return "", err
	}
	defer kp.Wipe()
	return kp.PublicKey()
}

func retiredKeyStatus(key *NKeyStorage) (*PreviousKeyStatus, error) {
	if key == nil || key.Previous == nil {
		return nil, nil
	}
	kp, err := nkeys.FromSeed(key.Previous.Seed)
	if err != nil {
		return nil, err
	}
	defer kp.Wipe()
	id, err := kp.ID()
	if err != nil {
		return nil, err
	}
	return &PreviousKeyStatus{
		ID:        id,
		Algorithm: algorithmName(kp.Algorithm()),
		RetiredAt: key.Previous.RetiredAt,
		DropAt:    key.Previous.DropAt,
	}, nil
}

// operatorSeedFor returns the operator key that signs accounts of algorithm without a signing key.
func operatorSeedFor(operatorKey *NKeyStorage, accountAlgorithm string) []byte {
	// servers still on the old operator JWT trust only the retired key, and ed25519 accounts need no ML-DSA signer
	alg, _ := parseAlgorithm(storedAlgorithm(accountAlgorithm))
	if operatorKey.Previous != nil && !alg.IsPostQuantum() {
		return operatorKey.Previous.Seed
	}
	return operatorKey.Seed
}

// accountsUsingRetiredOperatorKey lists the accounts whose stored JWT is signed by the operator's retired key.
func accountsUsingRetiredOperatorKey(ctx context.Context, storage logical.Storage, operator string, retiredID string) ([]string, error) {
	accounts, err := listAccountIssues(ctx, storage, operator)
	if err != nil {
		return nil, err
	}
	var using []string
	for _, name := range accounts {
		stored, err := readAccountJWT(ctx, storage, JWTParameters{
			Operator: operator,
			Account:  name,
		})
		if err != nil {
			return nil, err
		}
		if stored == nil {
			continue
		}
		token, err := jwt.ParseUnverified(stored.JWT)
		if err != nil {
			return nil, err
		}
		if token.Issuer() == retiredID {
			using = append(using, name)
		}
	}
	return using, nil
}

// retiredAccountKeyDropAt returns when an account's retired key can go: after the creds its users hold expire.
func retiredAccountKeyDropAt(ctx context.Context, storage logical.Storage, operator string, account string) (int64, []string, error) {
	users, err := listUserIssues(ctx, storage, IssueUserParameters{
		Operator: operator,
		Account:  account,
	})
	if err != nil {
		return 0, nil, err
	}
	var longest int64
	var withoutTTL []string
	for _, name := range users {
		user, err := readUserIssue(ctx, storage, IssueUserParameters{
			Operator: operator,
			Account:  account,
			User:     name,
		})
		if err != nil {
			return 0, nil, err
		}
		if user == nil || user.UseSigningKey != "" {
			continue
		}
		// the plugin signs fresh creds for the push user on every push
		if user.CredsTTL <= 0 && (account != DefaultSysAccountName || name != DefaultPushUser) {
			withoutTTL = append(withoutTTL, name)
		}
		longest = max(longest, user.CredsTTL)
	}
	return time.Now().Unix() + longest, withoutTTL, nil
}

// dropRetiredAccountKey drops the retired key of the account's key once its time is up and re-signs the account.
func dropRetiredAccountKey(ctx context.Context, storage logical.Storage, issue *IssueAccountStorage, key *NKeyStorage) (bool, error) {
	if key.Previous.DropAt > time.Now().Unix() {
		return false, nil
	}
	op, err := readOperatorIssue(ctx, storage, IssueOperatorParameters{Operator: issue.Operator})
	if err != nil {
		return false, err
	}
	pushes := op != nil && op.SyncAccountServer && op.Claims.AccountServerURL != ""
	// a server without the new system account JWT only accepts pushes signed with the retired key;
	// LastSync has whole seconds, so a push in the rotation's second may still be of the old JWT
	if pushes && issue.Status.AccountServer.LastSync <= key.Previous.RetiredAt {
		return false, nil
	}
	// a failed re-sign keeps the key, otherwise the JWT would list it with nothing left to retry
	err = logical.WithTransaction(ctx, storage, func(s logical.Storage) error {
		key.Previous = nil
		if err := storeInStorage(ctx, s, getAccountNkeyPath(issue.Operator, issue.Account), key); err != nil {
			return err
		}
		return refreshAccount(ctx, s, issue, false)
	})
	return err == nil, err
}

// dropRetiredOperatorKey drops the operator's retired key once no account is signed by it and re-signs the operator.
func (b *NatsBackend) dropRetiredOperatorKey(ctx context.Context, storage logical.Storage, operator string) error {
	defer locksutil.LockWithUnlock(b.locks, operator)()

	issue, err := readOperatorIssue(ctx, storage, IssueOperatorParameters{Operator: operator})
	if err != nil || issue == nil {
		return err
	}
	path := getOperatorNkeyPath(operator)
	key, err := readNkey(ctx, storage, path)
	if err != nil || key == nil || key.Previous == nil {
		return err
	}
	retiredID, err := keyIDFromSeed(key.Previous.Seed)
	if err != nil {
		return err
	}
	using, err := accountsUsingRetiredOperatorKey(ctx, storage, operator, retiredID)
	if err != nil || len(using) > 0 {
		return err
	}
	return logical.WithTransaction(ctx, storage, func(s logical.Storage) error {
		key.Previous = nil
		if err := storeInStorage(ctx, s, path, key); err != nil {
			return err
		}
		return refreshOperator(ctx, s, issue, false)
	})
}

// retireUserID keeps id until the creds issued for it expire, so deleting the user can still revoke it.
func retireUserID(user *IssueUserStorage, id string) {
	now := time.Now().Unix()
	for retired, expires := range user.RetiredIDs {
		if expires <= now {
			delete(user.RetiredIDs, retired)
		}
	}
	if user.RetiredIDs == nil {
		user.RetiredIDs = map[string]int64{}
	}
	user.RetiredIDs[id] = now + user.CredsTTL
}

// revokeUserIDs revokes ids in account and marks its JWT stale, so the periodic job publishes them if this write's refresh fails.
func revokeUserIDs(account *IssueAccountStorage, ids ...string) {
	if account.Status.Revocations == nil {
		account.Status.Revocations = map[string]int64{}
	}
	now := time.Now().Unix()
	for _, id := range ids {
		account.Status.Revocations[id] = now
	}
	account.Status.Account.JWT = false
}

// rotatedUserKey returns a new key for the user and the ID of the key it replaces, or nil when no key is stored yet.
func rotatedUserKey(ctx context.Context, storage logical.Storage, params IssueUserParameters, algorithm string) (*NKeyStorage, string, error) {
	stored, err := readUserNkey(ctx, storage, NkeyParameters{
		Operator: params.Operator,
		Account:  params.Account,
		User:     params.User,
	})
	if err != nil || stored == nil {
		return nil, "", err
	}
	oldID, err := keyIDFromSeed(stored.Seed)
	if err != nil {
		return nil, "", err
	}
	seed, err := createSeed(nkeys.PrefixByteUser, algorithm)
	if err != nil {
		return nil, "", err
	}
	return &NKeyStorage{Seed: seed}, oldID, nil
}
