package natsbackend

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/claims/common"
	"github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/resolver"
	"github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/stm"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/locksutil"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/rs/zerolog/log"

	v1alpha1 "github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/claims/account/v1alpha1"
)

type IssueAccountStorage struct {
	Operator       string                 `json:"operator"`
	Account        string                 `json:"account"`
	Algorithm      string                 `json:"algorithm,omitempty"`
	UseSigningKey  string                 `json:"useSigningKey"`
	RevocationsTTL int64                  `json:"revocationsTTL"`
	Claims         v1alpha1.AccountClaims `json:"claims"`
	Status         IssueAccountStatus     `json:"status"`
}

// IssueAccountParameters is the user facing interface for configuring an account issue.
// Using pascal case on purpose.
// +k8s:deepcopy-gen=true
type IssueAccountParameters struct {
	Operator       string                 `json:"operator"`
	Account        string                 `json:"account"`
	Algorithm      string                 `json:"algorithm,omitempty"`
	ImportSeed     string                 `json:"importSeed,omitempty"`
	ImportID       string                 `json:"importId,omitempty"`
	UseSigningKey  string                 `json:"useSigningKey,omitempty"`
	RevocationsTTL int64                  `json:"revocationsTTL,omitempty"`
	Claims         v1alpha1.AccountClaims `json:"claims,omitempty"`
}

func issueAccountParams(data *framework.FieldData) (IssueAccountParameters, error) {
	params := IssueAccountParameters{
		Operator:       get[string](data, "operator"),
		Account:        get[string](data, "account"),
		Algorithm:      get[string](data, "algorithm"),
		ImportSeed:     get[string](data, "importSeed"),
		ImportID:       get[string](data, "importId"),
		UseSigningKey:  get[string](data, "useSigningKey"),
		RevocationsTTL: int64(get[int](data, "revocationsTTL")),
	}
	err := stm.MapToStruct(get[map[string]interface{}](data, "claims"), &params.Claims)
	return params, err
}

type IssueAccountData struct {
	Operator       string                 `json:"operator"`
	Account        string                 `json:"account"`
	Algorithm      string                 `json:"algorithm"`
	AccountID      string                 `json:"accountId,omitempty"`
	UseSigningKey  string                 `json:"useSigningKey"`
	RevocationsTTL int64                  `json:"revocationsTTL"`
	Claims         v1alpha1.AccountClaims `json:"claims"`
	Status         IssueAccountStatus     `json:"status"`
}

type IssueAccountStatus struct {
	Account       IssueStatus         `json:"account"`
	AccountServer AccountServerStatus `json:"accountServer"`
	Revocations   map[string]int64    `json:"revocations"`
	// PreviousKey is only filled in reads.
	PreviousKey *PreviousKeyStatus `json:"previousKey,omitempty"`
}

type AccountServerStatus struct {
	Synced   bool  `json:"synced"`
	LastSync int64 `json:"lastSync"`
}

func pathAccountIssue(b *NatsBackend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "issue/operator/" + framework.GenericNameRegex("operator") + "/account/" + framework.GenericNameRegex("account") + "$",
			Fields: map[string]*framework.FieldSchema{
				"operator": {
					Type:        framework.TypeString,
					Description: "operator identifier",
					Required:    false,
				},
				"account": {
					Type:        framework.TypeString,
					Description: "account identifier",
					Required:    false,
				},
				"algorithm": {
					Type:        framework.TypeString,
					Description: "Key algorithm: ed25519, mldsa44, mldsa65 or mldsa87. Required on create, cannot be changed.",
					Required:    false,
				},
				"importSeed": {
					Type:        framework.TypeString,
					Description: "Account seed to import instead of generating a key. Only on create; on update it must match the stored key.",
					Required:    false,
				},
				"importId": {
					Type:        framework.TypeString,
					Description: "Account ID for importSeed, when the account was rotated to that post-quantum key elsewhere. On update it must match.",
					Required:    false,
				},
				"useSigningKey": {
					Type:        framework.TypeString,
					Description: "Explicitly specified operator signing key to sign the account",
					Required:    false,
				},
				"claims": {
					Type:        framework.TypeMap,
					Description: "Account claims (jwt.AccountClaims from github.com/nats-io/jwt/v2)",
					Required:    false,
				},
				"revocationsTTL": {
					Type:        framework.TypeInt,
					Description: "How long the managed revocations (from deleted users) should be kept for, in seconds",
					Required:    false,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.pathAddAccountIssue,
				},
				logical.UpdateOperation: &framework.PathOperation{
					Callback: b.pathAddAccountIssue,
				},
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.pathReadAccountIssue,
				},
				logical.DeleteOperation: &framework.PathOperation{
					Callback: b.pathDeleteAccountIssue,
				},
			},
			HelpSynopsis:    `Manages account Issue's.`,
			HelpDescription: ``,
		},
		{
			Pattern: "issue/operator/" + framework.GenericNameRegex("operator") + "/account/?$",
			Fields: map[string]*framework.FieldSchema{
				"operator": {
					Type:        framework.TypeString,
					Description: "operator identifier",
					Required:    false,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.pathListAccountIssue,
				},
			},
			HelpSynopsis:    "pathRoleListHelpSynopsis",
			HelpDescription: "pathRoleListHelpDescription",
		},
	}
}

func (b *NatsBackend) pathAddAccountIssue(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params, err := issueAccountParams(data)
	if err != nil {
		return logical.ErrorResponse(DecodeFailedError), logical.ErrInvalidRequest
	}
	defer locksutil.LockWithUnlock(b.locks, params.Operator)()
	warnings, err := addAccountIssue(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(fmt.Sprintf("%s: %s", AddingIssueFailedError, err.Error())), nil
	}
	if len(warnings) > 0 {
		return &logical.Response{Warnings: warnings}, nil
	}
	return nil, nil
}

func (b *NatsBackend) pathReadAccountIssue(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params, err := issueAccountParams(data)
	if err != nil {
		return logical.ErrorResponse(DecodeFailedError), logical.ErrInvalidRequest
	}

	issue, err := readAccountIssue(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ReadingIssueFailedError), nil
	}

	if issue == nil {
		return logical.ErrorResponse(IssueNotFoundError), nil
	}

	key, err := readAccountNkey(ctx, req.Storage, NkeyParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
	})
	if err != nil {
		return logical.ErrorResponse(ReadingIssueFailedError), nil
	}
	var accountID string
	var previous *PreviousKeyStatus
	if key != nil {
		accountID, err = accountIDOf(key)
		if err != nil {
			return logical.ErrorResponse(ReadingIssueFailedError), nil
		}
		previous, err = retiredKeyStatus(key)
		if err != nil {
			return logical.ErrorResponse(ReadingIssueFailedError), nil
		}
	}

	return createResponseIssueAccountData(issue, accountID, previous)
}

func (b *NatsBackend) pathListAccountIssue(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params, err := issueAccountParams(data)
	if err != nil {
		return logical.ErrorResponse(DecodeFailedError), logical.ErrInvalidRequest
	}

	entries, err := listAccountIssues(ctx, req.Storage, params.Operator)
	if err != nil {
		return logical.ErrorResponse(ListIssuesFailedError), nil
	}

	return logical.ListResponse(entries), nil
}

func (b *NatsBackend) pathDeleteAccountIssue(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params, err := issueAccountParams(data)
	if err != nil {
		return logical.ErrorResponse(DecodeFailedError), logical.ErrInvalidRequest
	}
	defer locksutil.LockWithUnlock(b.locks, params.Operator)()

	// delete issue and all related nkeys and jwt
	err = deleteAccountIssue(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(DeleteIssueFailedError), nil
	}
	return nil, nil
}

func addAccountIssue(ctx context.Context, storage logical.Storage, params IssueAccountParameters) ([]string, error) {

	log.Info().
		Str("operator", params.Operator).Str("account", params.Account).
		Msgf("issue account")

	// store issue
	issue, keyChanged, warnings, err := storeAccountIssue(ctx, storage, params)
	if err != nil {
		return nil, err
	}

	return warnings, refreshAccount(ctx, storage, issue, keyChanged)
}

// refreshAccount creates missing nkeys, re-signs and pushes the JWT; keyChanged reports a key stored with the issue.
func refreshAccount(ctx context.Context, storage logical.Storage, issue *IssueAccountStorage, keyChanged bool) error {
	// create nkey and signing nkeys
	err := issueAccountNKeys(ctx, storage, *issue, keyChanged)
	if err != nil {
		return err
	}

	// expire any managed revocations
	expireRevocations(issue)

	// create jwt
	err = issueAccountJWT(ctx, storage, *issue)
	if err != nil {
		return err
	}

	err = refreshAccountResolverPush(ctx, storage, issue)
	if err != nil {
		return err
	}

	err = updateAccountStatus(ctx, storage, issue)
	if err != nil {
		return err
	}

	_, err = storeAccountIssueUpdate(ctx, storage, issue)
	if err != nil {
		return err
	}

	return nil
}

func readAccountIssue(ctx context.Context, storage logical.Storage, params IssueAccountParameters) (*IssueAccountStorage, error) {
	path := getAccountIssuePath(params.Operator, params.Account)
	return getFromStorage[IssueAccountStorage](ctx, storage, path)
}

func listAccountIssues(ctx context.Context, storage logical.Storage, operator string) ([]string, error) {
	path := getAccountIssuePath(operator, "")
	return listIssues(ctx, storage, path)
}

func accountsUsingSigningKey(ctx context.Context, storage logical.Storage, operator string, signingKey string) ([]string, error) {
	accounts, err := listAccountIssues(ctx, storage, operator)
	if err != nil {
		return nil, err
	}
	var using []string
	for _, account := range accounts {
		issue, err := readAccountIssue(ctx, storage, IssueAccountParameters{Operator: operator, Account: account})
		if err != nil {
			return nil, err
		}
		if issue != nil && issue.UseSigningKey == signingKey {
			using = append(using, account)
		}
	}
	return using, nil
}

func deleteAccountIssue(ctx context.Context, storage logical.Storage, params IssueAccountParameters) error {
	// get stored signing keys
	issue, err := readAccountIssue(ctx, storage, params)
	if err != nil {
		return err
	}
	if issue == nil {
		// nothing to delete
		return nil
	}

	// update resolver
	err = refreshAccountResolverDelete(ctx, storage, issue)
	if err != nil {
		return err
	}

	// delete account nkey
	nkey := NkeyParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
	}
	err = deleteAccountNkey(ctx, storage, nkey)
	if err != nil {
		return err
	}

	// delete account siginig nkeys
	for _, signingKey := range common.SigningKeyNames(issue.Claims.SigningKeys) {
		nkey := NkeyParameters{
			Operator: issue.Operator,
			Account:  issue.Account,
			Signing:  signingKey,
		}
		err := deleteAccountSigningNkey(ctx, storage, nkey)
		if err != nil {
			return err
		}
	}

	// delete account jwt
	jwt := JWTParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
	}
	err = deleteAccountJWT(ctx, storage, jwt)
	if err != nil {
		return err
	}

	// delete account issue
	path := getAccountIssuePath(issue.Operator, issue.Account)
	return deleteFromStorage(ctx, storage, path)
}

func storeAccountIssueUpdate(ctx context.Context, storage logical.Storage, issue *IssueAccountStorage) (*IssueAccountStorage, error) {
	path := getAccountIssuePath(issue.Operator, issue.Account)

	err := storeInStorage(ctx, storage, path, issue)
	if err != nil {
		return nil, err
	}
	return issue, nil
}

func storeAccountIssue(ctx context.Context, storage logical.Storage, params IssueAccountParameters) (*IssueAccountStorage, bool, []string, error) {
	path := getAccountIssuePath(params.Operator, params.Account)

	issue, err := getFromStorage[IssueAccountStorage](ctx, storage, path)
	if err != nil {
		return nil, false, nil, err
	}
	exists := issue != nil
	if !exists {
		issue = &IssueAccountStorage{}
	}

	algorithm, rotate, err := resolveEntityAlgorithm(params.Algorithm, issue.Algorithm, exists, "account", false)
	if err != nil {
		return nil, false, nil, err
	}
	keyAlgorithm := algorithm
	if rotate {
		keyAlgorithm = storedAlgorithm(issue.Algorithm)
		if params.ImportSeed != "" {
			return nil, false, nil, errors.New("account: importSeed cannot be combined with an algorithm change")
		}
	}
	signingKeys, err := resolveSigningKeys(params.Claims.SigningKeys, issue.Claims.SigningKeys, "account")
	if err != nil {
		return nil, false, nil, err
	}
	err = checkAccountSigner(ctx, storage, params.Operator, params.UseSigningKey, algorithm, signingKeys)
	if err != nil {
		return nil, false, nil, err
	}
	err = checkStoredAccountKeys(ctx, storage, params.Operator, params.Account, keyAlgorithm, signingKeys)
	if err != nil {
		return nil, false, nil, err
	}
	err = checkStoredUsers(ctx, storage, params.Operator, params.Account, algorithm, signingKeys)
	if err != nil {
		return nil, false, nil, err
	}
	key, err := accountImport(ctx, storage, params, algorithm)
	if err != nil {
		return nil, false, nil, err
	}
	var warnings []string
	if rotate {
		key, warnings, err = rotatedAccountKey(ctx, storage, params.Operator, params.Account, algorithm)
		if err != nil {
			return nil, false, nil, err
		}
	}

	if exists {
		requested := common.SigningKeyNames(signingKeys)
		for _, signingKey := range common.SigningKeyNames(issue.Claims.SigningKeys) {
			if slices.Contains(requested, signingKey) {
				continue
			}
			users, err := usersUsingSigningKey(ctx, storage, params.Operator, params.Account, signingKey)
			if err != nil {
				return nil, false, nil, err
			}
			if len(users) > 0 {
				return nil, false, nil, fmt.Errorf(
					"account signing key %s is used by users: %s",
					signingKey, strings.Join(users, ", "),
				)
			}
		}

		// delete removed signing keys
		for _, signingKey := range common.SigningKeyNames(issue.Claims.SigningKeys) {
			if !slices.Contains(requested, signingKey) {
				p := NkeyParameters{
					Operator: params.Operator,
					Account:  params.Account,
					Signing:  signingKey,
				}
				err := deleteAccountSigningNkey(ctx, storage, p)
				if err != nil {
					return nil, false, nil, err
				}
			}
		}
	}

	issue.Claims = params.Claims
	issue.Claims.SigningKeys = signingKeys
	issue.Operator = params.Operator
	issue.Account = params.Account
	issue.Algorithm = algorithm
	issue.UseSigningKey = params.UseSigningKey
	issue.RevocationsTTL = params.RevocationsTTL

	keyPath := getAccountNkeyPath(params.Operator, params.Account)
	err = storeTogether(ctx, storage, issueWrites(path, issue, keyPath, key)...)
	if err != nil {
		return nil, false, nil, err
	}
	return issue, key != nil, warnings, nil
}

// rotatedAccountKey replaces the account's key, keeping its ID and its old key until the creds signed by it expire.
func rotatedAccountKey(ctx context.Context, storage logical.Storage, operator string, account string, algorithm string) (*NKeyStorage, []string, error) {
	keyPath := getAccountNkeyPath(operator, account)
	key, err := rotatedKey(ctx, storage, keyPath, nkeys.PrefixByteAccount, algorithm)
	if err != nil || key == nil {
		return key, nil, err
	}
	key.AccountID, err = readAccountID(ctx, storage, operator, account)
	if err != nil {
		return nil, nil, err
	}
	dropAt, withoutTTL, err := retiredAccountKeyDropAt(ctx, storage, operator, account)
	if err != nil {
		return nil, nil, err
	}
	key.Previous.DropAt = dropAt
	var warnings []string
	if len(withoutTTL) > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"users without credsTTL must fetch new creds: %s",
			strings.Join(withoutTTL, ", "),
		))
	}
	return key, warnings, nil
}

// checkAccountSigner fails when the operator key that signs the account cannot sign its key or signing keys.
func checkAccountSigner(ctx context.Context, storage logical.Storage, operator string, useSigningKey string, algorithm string, signingKeys []common.SigningKey) error {
	op, err := readOperatorIssue(ctx, storage, IssueOperatorParameters{Operator: operator})
	if err != nil || op == nil {
		return err
	}
	signer := op.Algorithm
	if useSigningKey != "" {
		sk, ok := common.FindSigningKey(op.Claims.SigningKeys, useSigningKey)
		if !ok {
			return fmt.Errorf("operator signing key %s does not exist", useSigningKey)
		}
		signer = sk.Algorithm
	} else {
		operatorKey, err := readOperatorNkey(ctx, storage, NkeyParameters{Operator: operator})
		if err != nil {
			return err
		}
		if operatorKey != nil {
			signer, err = seedAlgorithm(operatorSeedFor(operatorKey, algorithm))
			if err != nil {
				return err
			}
		}
	}
	return checkSigner(signer, "operator", algorithm, "account", signingKeys)
}

// checkStoredUsers fails when the account cannot sign its stored users, including ones left from a deleted account.
func checkStoredUsers(ctx context.Context, storage logical.Storage, operator string, account string, algorithm string, signingKeys []common.SigningKey) error {
	users, err := listUserIssues(ctx, storage, IssueUserParameters{
		Operator: operator,
		Account:  account,
	})
	if err != nil {
		return err
	}
	for _, name := range users {
		user, err := readUserIssue(ctx, storage, IssueUserParameters{
			Operator: operator,
			Account:  account,
			User:     name,
		})
		if err != nil || user == nil {
			return err
		}
		signer := algorithm
		if user.UseSigningKey != "" {
			sk, ok := common.FindSigningKey(signingKeys, user.UseSigningKey)
			if !ok {
				continue
			}
			signer = sk.Algorithm
		}
		err = checkSigner(signer, "account", user.Algorithm, "user "+name, nil)
		if err != nil {
			return err
		}
	}
	return nil
}

func checkStoredAccountKeys(ctx context.Context, storage logical.Storage, operator string, account string, algorithm string, signingKeys []common.SigningKey) error {
	err := checkStoredKey(ctx, storage, getAccountNkeyPath(operator, account), algorithm)
	if err != nil {
		return err
	}
	for _, sk := range signingKeys {
		path := getAccountSigningNkeyPath(operator, account, sk.Name)
		err := checkStoredKey(ctx, storage, path, sk.Algorithm)
		if err != nil {
			return err
		}
	}
	return nil
}

// accountImport checks params.ImportSeed and params.ImportID and returns the key to store when the account has none yet.
func accountImport(ctx context.Context, storage logical.Storage, params IssueAccountParameters, algorithm string) (*NKeyStorage, error) {
	if params.ImportSeed == "" {
		if params.ImportID == "" {
			return nil, nil
		}
		id, err := readAccountID(ctx, storage, params.Operator, params.Account)
		if err != nil {
			return nil, err
		}
		if id == "" {
			return nil, errors.New("importId requires importSeed")
		}
		if id != params.ImportID {
			return nil, errors.New("importId does not match the account's ID")
		}
		return nil, nil
	}

	kp, err := parseImportSeed(params.ImportSeed, nkeys.PrefixByteAccount, algorithm)
	if err != nil {
		return nil, err
	}
	defer kp.Wipe()
	keyID, err := kp.ID()
	if err != nil {
		return nil, err
	}
	accountID := keyID
	if params.ImportID != "" {
		if !nkeys.IsValidAccountID(params.ImportID) {
			return nil, fmt.Errorf("importId %q is not an account ID", params.ImportID)
		}
		if params.ImportID != keyID && !kp.Algorithm().IsPostQuantum() {
			return nil, errors.New("an ed25519 account key can only be imported with its own ID")
		}
		accountID = params.ImportID
	}

	stored, err := readAccountNkey(ctx, storage, NkeyParameters{
		Operator: params.Operator,
		Account:  params.Account,
	})
	if err != nil {
		return nil, err
	}
	if stored != nil {
		if err := checkImportedSeed(kp, stored, "account"); err != nil {
			return nil, err
		}
		id, err := readAccountID(ctx, storage, params.Operator, params.Account)
		if err != nil {
			return nil, err
		}
		if params.ImportID != "" && params.ImportID != id {
			return nil, errors.New("importId does not match the account's ID")
		}
		return nil, nil
	}

	accounts, err := listAccountIssues(ctx, storage, params.Operator)
	if err != nil {
		return nil, err
	}
	for _, other := range accounts {
		if other == params.Account {
			continue
		}
		otherID, err := readAccountID(ctx, storage, params.Operator, other)
		if err != nil {
			return nil, err
		}
		if otherID == accountID {
			return nil, fmt.Errorf("account ID %s is already used by account %s", accountID, other)
		}
		nkey, err := readAccountNkey(ctx, storage, NkeyParameters{
			Operator: params.Operator,
			Account:  other,
		})
		if err != nil {
			return nil, err
		}
		if nkey == nil {
			continue
		}
		otherKeyID, err := keyIDFromSeed(nkey.Seed)
		if err != nil {
			return nil, err
		}
		if otherKeyID == keyID {
			return nil, fmt.Errorf("importSeed is already the key of account %s", other)
		}
	}

	seed, err := kp.Seed()
	if err != nil {
		return nil, err
	}
	imported := &NKeyStorage{Seed: seed}
	if accountID != keyID {
		imported.AccountID = accountID
	}
	return imported, nil
}

// readAccountID returns the account's ID, or "" when it has no key yet.
func readAccountID(ctx context.Context, storage logical.Storage, operator string, account string) (string, error) {
	nkey, err := readAccountNkey(ctx, storage, NkeyParameters{
		Operator: operator,
		Account:  account,
	})
	if err != nil || nkey == nil {
		return "", err
	}
	return accountIDOf(nkey)
}

// accountIDOf returns the ID of the account that key belongs to.
func accountIDOf(key *NKeyStorage) (string, error) {
	if key.AccountID != "" {
		return key.AccountID, nil
	}
	return keyIDFromSeed(key.Seed)
}

func issueAccountNKeys(ctx context.Context, storage logical.Storage, issue IssueAccountStorage, keyChanged bool) error {
	created, err := addAccountNkey(ctx, storage, issue.Operator, issue.Account, issue.Algorithm)
	if err != nil {
		return err
	}
	created = created || keyChanged
	refreshTheOperator := created && issue.Account == DefaultSysAccountName
	refreshUsers := created

	// issue account siginig nkeys
	for _, signingKey := range issue.Claims.SigningKeys {
		created, err := addAccountSigningNkey(
			ctx, storage, issue.Operator, issue.Account, signingKey.Name, signingKey.Algorithm,
		)
		if err != nil {
			return err
		}
		refreshUsers = refreshUsers || created
	}

	if refreshTheOperator {
		// force update of operator
		// so he gets updates from sys account
		op, err := readOperatorIssue(ctx, storage, IssueOperatorParameters{
			Operator: issue.Operator,
		})
		if err != nil {
			return err
		} else if op == nil {
			log.Warn().Str("operator", issue.Operator).Str("account", issue.Account).Msg("cannot refresh operator: operator issue does not exist")
			return nil
		}

		err = refreshOperator(ctx, storage, op, false)
		if err != nil {
			return err
		}
	}

	if refreshUsers {
		// force update of all existing users
		// so they can use the new account nkey to sign their jwt
		log.Info().Str("operator", issue.Operator).Str("account", issue.Account).Msg("managed nkeys modified, all users will be updated")
		err = updateUserIssues(ctx, storage, issue)
		if err != nil {
			log.Err(err).Str("operator", issue.Operator).Msg("failed to update users")
			return err
		}
	}

	log.Info().
		Str("operator", issue.Operator).Str("account", issue.Account).Msgf("nkey assigned")

	return nil
}

func issueAccountJWT(ctx context.Context, storage logical.Storage, issue IssueAccountStorage) error {
	useSigningKey := issue.UseSigningKey
	var seed []byte
	if useSigningKey == "" {
		data, err := readOperatorNkey(ctx, storage, NkeyParameters{
			Operator: issue.Operator,
		})
		if err != nil {
			return fmt.Errorf("could not read operator nkey: %s", err)
		}
		if data == nil {
			log.Error().
				Str("operator", issue.Operator).Str("account", issue.Account).
				Msgf("operator nkey does not exist: %s - Cannot create JWT.", issue.Operator)
			return fmt.Errorf("operator nkey does not exist: %s - Cannot create JWT", issue.Operator)
		}
		seed = operatorSeedFor(data, issue.Algorithm)
	} else {
		data, err := readOperatorSigningNkey(ctx, storage, NkeyParameters{
			Operator: issue.Operator,
			Signing:  useSigningKey,
		})
		if err != nil {
			return fmt.Errorf("could not read signing nkey: %s", err)
		}
		if data == nil {
			log.Error().
				Str("operator", issue.Operator).Str("account", issue.Account).
				Msgf("operator signing nkey does not exist: %s - Cannot create JWT.", useSigningKey)
			return fmt.Errorf("operator signing nkey does not exist: %s - Cannot create JWT", useSigningKey)
		}
		seed = data.Seed
	}
	signingKeyPair, err := nkeys.FromSeed(seed)
	if err != nil {
		return err
	}
	defer signingKeyPair.Wipe()

	data, err := readAccountNkey(ctx, storage, NkeyParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
	})
	if err != nil {
		return fmt.Errorf("could not read account nkey: %s", err)
	}
	if data == nil {
		return fmt.Errorf("account nkey does not exist")
	}
	accountKeyPair, err := nkeys.FromSeed(data.Seed)
	if err != nil {
		return err
	}
	defer accountKeyPair.Wipe()
	accountPublicKey, err := accountKeyPair.PublicKey()
	if err != nil {
		return err
	}
	accountID := data.AccountID
	if accountID == "" {
		accountID, err = accountKeyPair.ID()
		if err != nil {
			return err
		}
	}

	// receive public keys of signing keys
	var signingPublicKeys []string
	for _, signingKey := range common.SigningKeyNames(issue.Claims.SigningKeys) {
		data, err := readAccountSigningNkey(ctx, storage, NkeyParameters{
			Operator: issue.Operator,
			Account:  issue.Account,
			Signing:  signingKey,
		})
		if err != nil {
			return fmt.Errorf("could not read signing key")
		}
		if data == nil {
			log.Warn().
				Str("operator", issue.Operator).Str("account", issue.Account).
				Msgf("signing nkey does not exist: %s - Cannot create jwt.", signingKey)
			continue
		}
		accountSigningKeyPair, err := nkeys.FromSeed(data.Seed)
		if err != nil {
			return err
		}
		signingPublicKey, err := accountSigningKeyPair.PublicKey()
		accountSigningKeyPair.Wipe()
		if err != nil {
			return err
		}
		signingPublicKeys = append(signingPublicKeys, signingPublicKey)
	}
	if data.Previous != nil {
		previousPublicKey, err := seedPublicKey(data.Previous.Seed)
		if err != nil {
			return err
		}
		signingPublicKeys = append(signingPublicKeys, previousPublicKey)
	}

	issue.Claims.ClaimsData.Subject = accountID
	issue.Claims.ClaimsData.IssuedAt = time.Now().Unix()
	issue.Claims.ClaimsData.Name = issue.Account
	natsJwt, err := v1alpha1.Convert(&issue.Claims)
	if err != nil {
		return fmt.Errorf("could not convert claims to nats jwt: %s", err)
	}
	// ML-DSA account keys go into public_key; the subject stays the account ID
	err = natsJwt.SetPrincipal(accountPublicKey)
	if err != nil {
		return fmt.Errorf("could not set account key: %s", err)
	}
	// TODO: dont know how to handle scopes of signing keys
	if len(signingPublicKeys) > 0 {
		natsJwt.SigningKeys = jwt.SigningKeys{}
		natsJwt.SigningKeys.Add(signingPublicKeys...)
	}

	// Append managed revocations
	if len(issue.Status.Revocations) > 0 {
		if natsJwt.Revocations == nil {
			natsJwt.Revocations = make(jwt.RevocationList)
		}

		for key, exp := range issue.Status.Revocations {
			natsJwt.Revocations[key] = exp
		}
	}

	token, err := natsJwt.Encode(signingKeyPair)
	if err != nil {
		return fmt.Errorf("could not encode account jwt: %s", err)
	}

	// store account jwt
	err = addAccountJWT(ctx, storage, JWTParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
		JWTStorage: JWTStorage{
			JWT: token,
		},
	})
	if err != nil {
		return err
	}
	log.Info().
		Str("operator", issue.Operator).Str("account", issue.Account).
		Msgf("jwt nkey assigned")
	return nil
}

func updateUserIssues(ctx context.Context, storage logical.Storage, issue IssueAccountStorage) error {

	users, err := listUserIssues(ctx, storage, IssueUserParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
	})
	if err != nil {
		return err
	}

	var errs []error
	for _, name := range users {
		user, err := readUserIssue(ctx, storage, IssueUserParameters{
			Operator: issue.Operator,
			Account:  issue.Account,
			User:     name,
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("user %s: %w", name, err))
			continue
		}
		if user == nil {
			continue
		}
		err = refreshUser(ctx, storage, user)
		if err != nil {
			errs = append(errs, fmt.Errorf("user %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

type AccountResolverAction string

const (
	AccountResolverActionPush   AccountResolverAction = "push"
	AccountResolverActionDelete AccountResolverAction = "delete"
)

func refreshAccountResolverPush(ctx context.Context, storage logical.Storage, issue *IssueAccountStorage) error {
	return refreshAccountResolver(ctx, storage, issue, AccountResolverActionPush)
}

func refreshAccountResolverDelete(ctx context.Context, storage logical.Storage, issue *IssueAccountStorage) error {
	return refreshAccountResolver(ctx, storage, issue, AccountResolverActionDelete)
}

func refreshAccountResolver(ctx context.Context, storage logical.Storage, issue *IssueAccountStorage, action AccountResolverAction) error {
	// read operator issue
	op, err := readOperatorIssue(ctx, storage, IssueOperatorParameters{
		Operator: issue.Operator,
	})
	if err != nil {
		return err
	} else if op == nil {
		log.Warn().
			Str("operator", issue.Operator).Str("account", issue.Account).
			Msgf("operator issue does not exist - can't sync account server.")
		return nil
	} else if !op.SyncAccountServer {
		return nil
	} else if op.Claims.AccountServerURL == "" {
		log.Warn().
			Str("operator", issue.Operator).Str("account", issue.Account).
			Msgf("account server url is not set - can't sync account server.")
		return nil
	}

	// read account jwt
	accJWT, err := readAccountJWT(ctx, storage, JWTParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
	})
	if err != nil {
		return err
	} else if accJWT == nil {
		log.Warn().Str("operator", issue.Operator).
			Str("account", issue.Account).
			Msg("cannot sync account server: account jwt does not exist")
		return nil
	}

	// read system account user
	sysUser, err := readUserIssue(ctx, storage, IssueUserParameters{
		Operator: issue.Operator,
		Account:  DefaultSysAccountName,
		User:     DefaultPushUser,
	})
	if err != nil {
		return err
	} else if sysUser == nil {
		log.Warn().Str("operator", issue.Operator).
			Str("account", issue.Account).
			Msg("cannot sync account server: system account user does not exist")
		return nil
	}

	// generate system user creds
	sysUserCreds, err := signUserCreds(ctx, storage, true, IssueUserParameters{
		Operator: issue.Operator,
		Account:  DefaultSysAccountName,
		User:     DefaultPushUser,
	})
	if err != nil {
		return err
	}

	// read system account user nkey
	sysUserNkey, err := readUserNkey(ctx, storage, NkeyParameters{
		Operator: issue.Operator,
		Account:  DefaultSysAccountName,
		User:     DefaultPushUser,
	})
	if err != nil {
		return err
	} else if sysUserNkey == nil {
		log.Error().Str("operator", issue.Operator).
			Str("account", issue.Account).
			Msg("cannot sync account server: system account user nkey does not exist")
		return nil
	}

	sysUserKp, err := nkeys.FromSeed(sysUserNkey.Seed)
	if err != nil {
		return err
	}
	defer sysUserKp.Wipe()

	// build TLS config from operator issue; every field is independent and optional
	tlsCfg := &resolver.TLSConfig{
		CACert:     op.TLSCACert,
		ClientCert: op.TLSClientCert,
		ClientKey:  op.TLSClientKey,
		TLSFirst:   op.TLSFirst,
	}

	// connect to nats
	resolver, err := resolver.NewResolver(op.Claims.AccountServerURL, []byte(sysUserCreds.jwt), sysUserKp, tlsCfg)
	if err != nil {
		log.Warn().Str("operator", issue.Operator).
			Str("account", issue.Account).
			Err(err).
			Msg("cannot create connection to account server")
		resolver.CloseConnection()
		return nil
	}
	defer resolver.CloseConnection()

	switch {
	case action == AccountResolverActionPush:
		err = resolver.PushAccount(issue.Account, []byte(accJWT.JWT))
		if err != nil {
			log.Error().Str("operator", issue.Operator).
				Str("account", issue.Account).
				Err(err).
				Msg("cannot sync account server (add)")
			resolver.CloseConnection()
			return nil
		}
	case action == AccountResolverActionDelete:
		operatorNkey, err := readOperatorNkey(ctx, storage, NkeyParameters{
			Operator: issue.Operator,
		})
		if err != nil {
			return err
		} else if operatorNkey == nil {
			log.Warn().Str("operator", issue.Operator).
				Msg("cannot sync account server: operator nkey does not exist")
			return nil
		}
		accountID, err := readAccountID(ctx, storage, issue.Operator, issue.Account)
		if err != nil {
			return err
		} else if accountID == "" {
			log.Warn().Str("operator", issue.Operator).
				Str("account", issue.Account).
				Msg("cannot sync account server: account nkey does not exist")
			return nil
		}
		operatorSeed := operatorNkey.Seed
		if operatorNkey.Previous != nil {
			// servers on the old operator JWT trust only the retired key, the others trust it as a signing key
			operatorSeed = operatorNkey.Previous.Seed
		}
		operatorKeypair, err := nkeys.FromSeed(operatorSeed)
		if err != nil {
			return err
		}
		_, err = resolver.DeleteAccounts([]string{accountID}, operatorKeypair)
		if err != nil {
			log.Error().Str("operator", issue.Operator).
				Str("account", issue.Account).
				Err(err).
				Msg("cannot sync account server (delete)")
			resolver.CloseConnection()
			return nil
		}
	}

	// update issue status
	issue.Status.AccountServer.Synced = true
	issue.Status.AccountServer.LastSync = time.Now().Unix()
	return nil
}

func getAccountIssuePath(operator string, account string) string {
	return "issue/operator/" + operator + "/account/" + account
}

func createResponseIssueAccountData(issue *IssueAccountStorage, accountID string, previous *PreviousKeyStatus) (*logical.Response, error) {
	data := &IssueAccountData{
		Operator:       issue.Operator,
		Account:        issue.Account,
		Algorithm:      storedAlgorithm(issue.Algorithm),
		AccountID:      accountID,
		UseSigningKey:  issue.UseSigningKey,
		RevocationsTTL: issue.RevocationsTTL,
		Claims:         issue.Claims,
		Status:         issue.Status,
	}
	data.Status.PreviousKey = previous

	rval := map[string]interface{}{}
	err := stm.StructToMap(data, &rval)
	if err != nil {
		return nil, err
	}

	resp := &logical.Response{
		Data: rval,
	}
	return resp, nil
}

func anyExpiredRevocations(issue *IssueAccountStorage) bool {
	if issue.RevocationsTTL > 0 && issue.Status.Revocations != nil {
		revokeOlderThan := time.Now().Add((-1) * time.Duration(issue.RevocationsTTL) * time.Second).Unix()

		for _, exp := range issue.Status.Revocations {
			if exp < revokeOlderThan {
				return true
			}
		}
	}

	return false
}

func expireRevocations(issue *IssueAccountStorage) {
	if issue.RevocationsTTL > 0 && issue.Status.Revocations != nil {
		revokeOlderThan := time.Now().Add((-1) * time.Duration(issue.RevocationsTTL) * time.Second).Unix()

		for key, exp := range issue.Status.Revocations {
			if exp < revokeOlderThan {
				delete(issue.Status.Revocations, key)
			}
		}
	}
}

func updateAccountStatus(ctx context.Context, storage logical.Storage, issue *IssueAccountStorage) error {
	// account status
	nkey, err := readAccountNkey(ctx, storage, NkeyParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
	})
	if err != nil {
		return err
	}

	if nkey == nil {
		issue.Status.Account.Nkey = false
	} else {
		issue.Status.Account.Nkey = true
	}

	jwt, err := readAccountJWT(ctx, storage, JWTParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
	})

	if err != nil {
		return err
	}

	if jwt == nil {
		issue.Status.Account.JWT = false
	} else {
		issue.Status.Account.JWT = true
	}

	return nil
}

func accountSignerExists(ctx context.Context, storage logical.Storage, account *IssueAccountStorage) (bool, error) {
	var nkey *NKeyStorage
	var err error
	if account.UseSigningKey == "" {
		nkey, err = readOperatorNkey(ctx, storage, NkeyParameters{Operator: account.Operator})
	} else {
		nkey, err = readOperatorSigningNkey(ctx, storage, NkeyParameters{Operator: account.Operator, Signing: account.UseSigningKey})
	}
	return nkey != nil, err
}

func addUserToRevocationList(ctx context.Context, storage logical.Storage, account *IssueAccountStorage, user *IssueUserStorage) error {
	userNkey, err := readUserNkey(ctx, storage, NkeyParameters{
		Operator: account.Operator,
		Account:  account.Account,
		User:     user.User,
	})
	if err != nil {
		return err
	} else if userNkey == nil {
		return nil
	}
	userID, err := keyIDFromSeed(userNkey.Seed)
	if err != nil {
		return err
	}

	// add user to revocation list and store
	if account.Status.Revocations == nil {
		account.Status.Revocations = make(map[string]int64)
	}
	account.Status.Revocations[userID] = time.Now().Unix()

	path := getAccountIssuePath(account.Operator, account.Account)
	err = storeInStorage(ctx, storage, path, &account)
	if err != nil {
		return err
	}
	// reissue account jwt and push by refresing account
	return refreshAccount(ctx, storage, account, false)
}
