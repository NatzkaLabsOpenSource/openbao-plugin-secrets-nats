package natsbackend

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/helper/locksutil"
	"github.com/openbao/openbao/sdk/v2/logical"

	"github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/claims/common"
)

const (
	storageVersionPath = "storage-version"
	// storageVersion 1 records the algorithm of every issue and signing key.
	storageVersion = 1
)

type storedVersion struct {
	Version int `json:"version"`
}

func (b *NatsBackend) initialize(ctx context.Context, req *logical.InitializationRequest) error {
	// storage is read-only on standbys and replicated mounts; the active node migrates it
	replication := b.System().ReplicationState()
	if replication.HasState(consts.ReplicationDRSecondary|consts.ReplicationPerformanceStandby) ||
		(!b.System().LocalMount() && replication.HasState(consts.ReplicationPerformanceSecondary)) {
		return nil
	}

	err := logical.WithTransaction(ctx, req.Storage, func(s logical.Storage) error {
		return migrateStorage(ctx, s, b)
	})
	if err != nil {
		b.Logger().Error("storage migration failed", "error", err)
		return err
	}
	return nil
}

func migrateStorage(ctx context.Context, storage logical.Storage, b *NatsBackend) error {
	current, err := getFromStorage[storedVersion](ctx, storage, storageVersionPath)
	if err != nil {
		return err
	}
	if current != nil && current.Version >= storageVersion {
		return nil
	}

	// list storage prefixes, not parent issues, so orphaned accounts and users migrate too
	operators, err := listNames(ctx, storage, getOperatorIssuePath(""))
	if err != nil {
		return err
	}
	var errs []error
	for _, operator := range operators {
		if err := migrateOperator(ctx, storage, b, operator); err != nil {
			errs = append(errs, fmt.Errorf("operator %s: %w", operator, err))
		}
	}
	// unmigrated issues still work because a missing algorithm reads as ed25519
	if err := errors.Join(errs...); err != nil {
		b.Logger().Error("storage migration skipped issues", "error", err)
	}

	b.Logger().Info("storage migrated", "version", storageVersion)
	return storeInStorage(ctx, storage, storageVersionPath, &storedVersion{Version: storageVersion})
}

func migrateOperator(ctx context.Context, storage logical.Storage, b *NatsBackend, operator string) error {
	defer locksutil.LockWithUnlock(b.locks, operator)()

	errs := []error{migrateOperatorIssue(ctx, storage, operator)}
	accounts, err := listNames(ctx, storage, getAccountIssuePath(operator, ""))
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, account := range accounts {
		if err := migrateAccount(ctx, storage, operator, account); err != nil {
			errs = append(errs, fmt.Errorf("account %s: %w", account, err))
		}
	}
	return errors.Join(errs...)
}

func migrateOperatorIssue(ctx context.Context, storage logical.Storage, operator string) error {
	issue, err := readOperatorIssue(ctx, storage, IssueOperatorParameters{Operator: operator})
	if err != nil || issue == nil {
		return err
	}
	issue.Algorithm, err = migratedAlgorithm(ctx, storage, issue.Algorithm, getOperatorNkeyPath(operator))
	if err != nil {
		return err
	}
	signingKeyPath := func(name string) string {
		return getOperatorSigningNkeyPath(operator, name)
	}
	issue.Claims.SigningKeys, err = migratedSigningKeys(ctx, storage, issue.Claims.SigningKeys, signingKeyPath)
	if err != nil {
		return err
	}
	return storeInStorage(ctx, storage, getOperatorIssuePath(operator), issue)
}

func migrateAccount(ctx context.Context, storage logical.Storage, operator string, account string) error {
	errs := []error{migrateAccountIssue(ctx, storage, operator, account)}
	users, err := listNames(ctx, storage, getUserIssuePath(operator, account, ""))
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, user := range users {
		if err := migrateUserIssue(ctx, storage, operator, account, user); err != nil {
			errs = append(errs, fmt.Errorf("user %s: %w", user, err))
		}
	}
	return errors.Join(errs...)
}

func migrateAccountIssue(ctx context.Context, storage logical.Storage, operator string, account string) error {
	issue, err := readAccountIssue(ctx, storage, IssueAccountParameters{
		Operator: operator,
		Account:  account,
	})
	if err != nil || issue == nil {
		return err
	}
	keyPath := getAccountNkeyPath(operator, account)
	issue.Algorithm, err = migratedAlgorithm(ctx, storage, issue.Algorithm, keyPath)
	if err != nil {
		return err
	}
	signingKeyPath := func(name string) string {
		return getAccountSigningNkeyPath(operator, account, name)
	}
	issue.Claims.SigningKeys, err = migratedSigningKeys(ctx, storage, issue.Claims.SigningKeys, signingKeyPath)
	if err != nil {
		return err
	}
	return storeInStorage(ctx, storage, getAccountIssuePath(operator, account), issue)
}

func migrateUserIssue(ctx context.Context, storage logical.Storage, operator string, account string, user string) error {
	issue, err := readUserIssue(ctx, storage, IssueUserParameters{
		Operator: operator,
		Account:  account,
		User:     user,
	})
	if err != nil || issue == nil {
		return err
	}
	keyPath := getUserNkeyPath(operator, account, user)
	issue.Algorithm, err = migratedAlgorithm(ctx, storage, issue.Algorithm, keyPath)
	if err != nil {
		return err
	}
	return storeInStorage(ctx, storage, getUserIssuePath(operator, account, user), issue)
}

// migratedAlgorithm returns the algorithm of the nkey at path, or ed25519 when there is no nkey yet.
func migratedAlgorithm(ctx context.Context, storage logical.Storage, current string, path string) (string, error) {
	if current != "" {
		return current, nil
	}
	nkey, err := readNkey(ctx, storage, path)
	if err != nil || nkey == nil {
		return AlgorithmEd25519, err
	}
	kp, err := nkeys.FromSeed(nkey.Seed)
	if err != nil {
		return "", err
	}
	defer kp.Wipe()
	return algorithmName(kp.Algorithm()), nil
}

func migratedSigningKeys(ctx context.Context, storage logical.Storage, keys []common.SigningKey, path func(string) string) ([]common.SigningKey, error) {
	for i, sk := range keys {
		alg, err := migratedAlgorithm(ctx, storage, sk.Algorithm, path(sk.Name))
		if err != nil {
			return nil, fmt.Errorf("signing key %s: %w", sk.Name, err)
		}
		keys[i].Algorithm = alg
	}
	return keys, nil
}

// listNames lists the entries directly under prefix, whether stored as a key, as a folder or both.
func listNames(ctx context.Context, storage logical.Storage, prefix string) ([]string, error) {
	entries, err := storage.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var names []string
	for _, e := range entries {
		name := strings.TrimSuffix(e, "/")
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names, nil
}
