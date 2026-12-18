package natsbackend

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/locksutil"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/rs/zerolog/log"

	"github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/claims/common"
	"github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/claims/user/v1alpha1"
	"github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/stm"
)

type IssueUserStorage struct {
	Operator      string              `json:"operator"`
	Account       string              `json:"account"`
	User          string              `json:"user"`
	Algorithm     string              `json:"algorithm,omitempty"`
	UseSigningKey string              `json:"useSigningKey"`
	Claims        v1alpha1.UserClaims `json:"claims"`
	CredsTTL      int64               `json:"credsTTL"`
	// CredsWithoutExpiry is set when the current key had creds without expiry before the current credsTTL.
	CredsWithoutExpiry bool `json:"credsWithoutExpiry,omitempty"`
	// RetiredIDs maps IDs of replaced keys that were not revoked to when their creds expire.
	RetiredIDs map[string]int64 `json:"retiredIds,omitempty"`
	Status     IssueUserStatus  `json:"status"`
}

// IssueUserParameters is the user facing interface for configuring a user issue.
// Using pascal case on purpose.
// +k8s:deepcopy-gen=true
type IssueUserParameters struct {
	Operator      string              `json:"operator"`
	Account       string              `json:"account"`
	User          string              `json:"user"`
	Algorithm     string              `json:"algorithm,omitempty"`
	ImportSeed    string              `json:"importSeed,omitempty"`
	UseSigningKey string              `json:"useSigningKey,omitempty"`
	Claims        v1alpha1.UserClaims `json:"claims,omitempty"`
	CredsTTL      int64               `json:"credsTTL,omitempty"`
}

func issueUserParams(data *framework.FieldData) (IssueUserParameters, error) {
	params := IssueUserParameters{
		Operator:      get[string](data, "operator"),
		Account:       get[string](data, "account"),
		User:          get[string](data, "user"),
		Algorithm:     get[string](data, "algorithm"),
		ImportSeed:    get[string](data, "importSeed"),
		UseSigningKey: get[string](data, "useSigningKey"),
		CredsTTL:      int64(get[int](data, "credsTTL")),
	}
	err := stm.MapToStruct(get[map[string]interface{}](data, "claims"), &params.Claims)
	return params, err
}

type IssueUserData struct {
	Operator      string              `json:"operator"`
	Account       string              `json:"account"`
	User          string              `json:"user"`
	Algorithm     string              `json:"algorithm"`
	UseSigningKey string              `json:"useSigningKey"`
	Claims        v1alpha1.UserClaims `json:"claims"`
	CredsTTL      int64               `json:"credsTTL"`
	Status        IssueUserStatus     `json:"status"`
}

type IssueUserStatus struct {
	User IssueStatus `json:"user"`
}

type IssuedCreds struct {
	jwt   string
	creds string
}

func pathUserIssue(b *NatsBackend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "issue/operator/" + framework.GenericNameRegex("operator") + "/account/" + framework.GenericNameRegex("account") + "/user/" + framework.GenericNameRegex("user") + "$",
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
				"user": {
					Type:        framework.TypeString,
					Description: "user identifier",
					Required:    false,
				},
				"algorithm": {
					Type:        framework.TypeString,
					Description: "Key algorithm: ed25519, mldsa44, mldsa65 or mldsa87. Required on create, cannot be changed.",
					Required:    false,
				},
				"importSeed": {
					Type:        framework.TypeString,
					Description: "User seed to import instead of generating a key. Only on create; on update it must match the stored key.",
					Required:    false,
				},
				"useSigningKey": {
					Type:        framework.TypeString,
					Description: "signing key identifier",
					Required:    false,
				},
				"claims": {
					Type:        framework.TypeMap,
					Description: "User claims (jwt.UserClaims from github.com/nats-io/jwt/v2)",
					Required:    false,
				},
				"credsTTL": {
					Type:        framework.TypeInt,
					Description: "How long the issued credentials should live for, in seconds",
					Required:    false,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.pathAddUserIssue,
				},
				logical.UpdateOperation: &framework.PathOperation{
					Callback: b.pathAddUserIssue,
				},
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.pathReadUserIssue,
				},
				logical.DeleteOperation: &framework.PathOperation{
					Callback: b.pathDeleteUserIssue,
				},
			},
			HelpSynopsis:    `Manages user cmd's.`,
			HelpDescription: ``,
		},
		{
			Pattern: "issue/operator/" + framework.GenericNameRegex("operator") + "/account/" + framework.GenericNameRegex("account") + "/user/?$",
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
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.pathListUserIssues,
				},
			},
			HelpSynopsis:    "pathRoleListHelpSynopsis",
			HelpDescription: "pathRoleListHelpDescription",
		},
	}
}

func (b *NatsBackend) pathAddUserIssue(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params, err := issueUserParams(data)
	if err != nil {
		return logical.ErrorResponse(DecodeFailedError), logical.ErrInvalidRequest
	}
	defer locksutil.LockWithUnlock(b.locks, params.Operator)()

	err = addUserIssue(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(fmt.Sprintf("%s: %s", AddingIssueFailedError, err.Error())), nil
	}
	if params.CredsTTL <= 0 {
		return &logical.Response{
			Warnings: []string{"creds without expiry are deprecated, set credsTTL"},
		}, nil
	}
	return nil, nil
}

func (b *NatsBackend) pathReadUserIssue(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params, err := issueUserParams(data)
	if err != nil {
		return logical.ErrorResponse(DecodeFailedError), logical.ErrInvalidRequest
	}

	issue, err := readUserIssue(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ReadingIssueFailedError), nil
	}

	if issue == nil {
		return logical.ErrorResponse(IssueNotFoundError), nil
	}

	return createResponseIssueUserData(issue)
}

func (b *NatsBackend) pathListUserIssues(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params, err := issueUserParams(data)
	if err != nil {
		return logical.ErrorResponse(DecodeFailedError), logical.ErrInvalidRequest
	}

	entries, err := listUserIssues(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ListIssuesFailedError), nil
	}

	return logical.ListResponse(entries), nil
}

func (b *NatsBackend) pathDeleteUserIssue(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params, err := issueUserParams(data)
	if err != nil {
		return logical.ErrorResponse(DecodeFailedError), logical.ErrInvalidRequest
	}
	defer locksutil.LockWithUnlock(b.locks, params.Operator)()

	// delete issue and all related nkeys
	err = deleteUserIssue(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(DeleteIssueFailedError), nil
	}
	return nil, nil
}

func addUserIssue(ctx context.Context, storage logical.Storage, params IssueUserParameters) error {
	log.Info().
		Str("operator", params.Operator).Str("account", params.Account).Str("user", params.User).
		Msgf("issue user")

	// store issue
	issue, revokedIn, err := storeUserIssue(ctx, storage, params)
	if err != nil {
		return err
	}

	err = refreshUser(ctx, storage, issue)
	if revokedIn != nil {
		// a retry does not rotate again, so the revocation is published even when refreshUser fails
		err = errors.Join(err, refreshAccount(ctx, storage, revokedIn, false))
	}
	return err
}

// refreshUser creates the user's nkey when missing and re-pushes accounts for the push user.
func refreshUser(ctx context.Context, storage logical.Storage, issue *IssueUserStorage) error {
	// create nkey and signing nkeys
	err := issueUserNKeys(ctx, storage, *issue)
	if err != nil {
		return err
	}

	updateUserStatus(ctx, storage, issue)

	_, err = storeUserIssueUpdate(ctx, storage, issue)
	if err != nil {
		return err
	}

	if issue.User == DefaultPushUser {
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

		err = refreshAccountResolvers(ctx, storage, op)
		if err != nil {
			return err
		}
	}
	return nil
}

func readUserIssue(ctx context.Context, storage logical.Storage, params IssueUserParameters) (*IssueUserStorage, error) {
	path := getUserIssuePath(params.Operator, params.Account, params.User)
	return getFromStorage[IssueUserStorage](ctx, storage, path)
}

func listUserIssues(ctx context.Context, storage logical.Storage, params IssueUserParameters) ([]string, error) {
	path := getUserIssuePath(params.Operator, params.Account, "")
	return listIssues(ctx, storage, path)
}

func usersUsingSigningKey(ctx context.Context, storage logical.Storage, operator string, account string, signingKey string) ([]string, error) {
	users, err := listUserIssues(ctx, storage, IssueUserParameters{Operator: operator, Account: account})
	if err != nil {
		return nil, err
	}
	var using []string
	for _, user := range users {
		issue, err := readUserIssue(ctx, storage, IssueUserParameters{Operator: operator, Account: account, User: user})
		if err != nil {
			return nil, err
		}
		if issue != nil && issue.UseSigningKey == signingKey {
			using = append(using, user)
		}
	}
	return using, nil
}

func deleteUserIssue(ctx context.Context, storage logical.Storage, params IssueUserParameters) error {
	// get stored signing keys
	issue, err := readUserIssue(ctx, storage, params)
	if err != nil {
		return err
	}
	if issue == nil {
		// nothing to delete
		return nil
	}

	// account revocation list handling for deleted user
	account, err := readAccountIssue(ctx, storage, IssueAccountParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
	})
	if err != nil {
		return err
	}
	if account != nil {
		signable, err := accountSignerExists(ctx, storage, account)
		if err != nil {
			return err
		}
		if signable {
			// add deleted user to revocation list and update the account JWT
			err = addUserToRevocationList(ctx, storage, account, issue)
			if err != nil {
				return err
			}
		} else {
			log.Warn().Str("operator", issue.Operator).Str("account", issue.Account).Str("user", issue.User).
				Msg("account cannot be re-signed, deleting user without revocation")
		}
	}

	// delete user nkey
	nkey := NkeyParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
		User:     issue.User,
	}
	err = deleteUserNkey(ctx, storage, nkey)
	if err != nil {
		return err
	}

	// delete user issue
	path := getUserIssuePath(issue.Operator, issue.Account, issue.User)
	return deleteFromStorage(ctx, storage, path)
}

func storeUserIssueUpdate(ctx context.Context, storage logical.Storage, issue *IssueUserStorage) (*IssueUserStorage, error) {
	path := getUserIssuePath(issue.Operator, issue.Account, issue.User)

	err := storeInStorage(ctx, storage, path, issue)
	if err != nil {
		return nil, err
	}
	return issue, nil
}

// storeUserIssue stores the user issue and returns the account when an algorithm change revoked the old key in it.
func storeUserIssue(ctx context.Context, storage logical.Storage, params IssueUserParameters) (*IssueUserStorage, *IssueAccountStorage, error) {
	account, err := readAccountIssue(ctx, storage, IssueAccountParameters{
		Operator: params.Operator,
		Account:  params.Account,
	})
	if err != nil {
		return nil, nil, err
	}
	if account == nil {
		return nil, nil, fmt.Errorf("account %s does not exist", params.Account)
	}

	path := getUserIssuePath(params.Operator, params.Account, params.User)

	issue, err := getFromStorage[IssueUserStorage](ctx, storage, path)
	if err != nil {
		return nil, nil, err
	}
	exists := issue != nil
	if !exists {
		issue = &IssueUserStorage{}
	}

	algorithm, rotate, err := resolveEntityAlgorithm(params.Algorithm, issue.Algorithm, exists, "user", true)
	if err != nil {
		return nil, nil, err
	}
	keyAlgorithm := algorithm
	if rotate {
		keyAlgorithm = storedAlgorithm(issue.Algorithm)
		if params.ImportSeed != "" {
			return nil, nil, errors.New("user: importSeed cannot be combined with an algorithm change")
		}
	}
	signer := account.Algorithm
	if params.UseSigningKey != "" {
		sk, ok := common.FindSigningKey(account.Claims.SigningKeys, params.UseSigningKey)
		if !ok {
			return nil, nil, fmt.Errorf("account signing key %s does not exist", params.UseSigningKey)
		}
		signer = sk.Algorithm
	}
	err = checkSigner(signer, "account", algorithm, "user", nil)
	if err != nil {
		return nil, nil, err
	}
	err = checkStoredKey(ctx, storage, getUserNkeyPath(params.Operator, params.Account, params.User), keyAlgorithm)
	if err != nil {
		return nil, nil, err
	}
	key, err := userImport(ctx, storage, params, algorithm)
	if err != nil {
		return nil, nil, err
	}
	withoutExpiry := exists && (issue.CredsWithoutExpiry || issue.CredsTTL <= 0)
	var revokedIn *IssueAccountStorage
	if rotate {
		var oldID string
		key, oldID, err = rotatedUserKey(ctx, storage, params, algorithm)
		if err != nil {
			return nil, nil, err
		}
		if oldID != "" {
			if withoutExpiry {
				revokeUserIDs(account, oldID)
				revokedIn = account
			} else {
				retireUserID(issue, oldID)
			}
		}
		withoutExpiry = false
	}

	issue.Claims = params.Claims
	issue.Operator = params.Operator
	issue.Account = params.Account
	issue.User = params.User
	issue.Algorithm = algorithm
	issue.UseSigningKey = params.UseSigningKey
	issue.CredsTTL = params.CredsTTL
	issue.CredsWithoutExpiry = withoutExpiry
	keyPath := getUserNkeyPath(params.Operator, params.Account, params.User)
	var writes []storageWrite
	if revokedIn != nil {
		// without transactions, the old key must not outlive a partial write unrevoked
		writes = append(writes, storageWrite{
			path:  getAccountIssuePath(params.Operator, params.Account),
			value: revokedIn,
		})
	}
	writes = append(writes, issueWrites(path, issue, keyPath, key)...)
	err = storeTogether(ctx, storage, writes...)
	if err != nil {
		return nil, nil, err
	}
	return issue, revokedIn, nil
}

// userImport checks params.ImportSeed and returns the key to store when the user has none yet.
func userImport(ctx context.Context, storage logical.Storage, params IssueUserParameters, algorithm string) (*NKeyStorage, error) {
	if params.ImportSeed == "" {
		return nil, nil
	}
	kp, err := parseImportSeed(params.ImportSeed, nkeys.PrefixByteUser, algorithm)
	if err != nil {
		return nil, err
	}
	defer kp.Wipe()

	stored, err := readUserNkey(ctx, storage, NkeyParameters{
		Operator: params.Operator,
		Account:  params.Account,
		User:     params.User,
	})
	if err != nil {
		return nil, err
	}
	if stored != nil {
		return nil, checkImportedSeed(kp, stored, "user")
	}

	id, err := kp.ID()
	if err != nil {
		return nil, err
	}
	// include users left from deleted accounts, which come back when the account is recreated
	accounts, err := listNames(ctx, storage, getAccountIssuePath(params.Operator, ""))
	if err != nil {
		return nil, err
	}
	for _, account := range accounts {
		users, err := listUserIssues(ctx, storage, IssueUserParameters{
			Operator: params.Operator,
			Account:  account,
		})
		if err != nil {
			return nil, err
		}
		for _, user := range users {
			nkey, err := readUserNkey(ctx, storage, NkeyParameters{
				Operator: params.Operator,
				Account:  account,
				User:     user,
			})
			if err != nil {
				return nil, err
			}
			if nkey == nil {
				continue
			}
			other, err := keyIDFromSeed(nkey.Seed)
			if err != nil {
				return nil, err
			}
			if other == id {
				return nil, fmt.Errorf("importSeed is already the key of user %s in account %s", user, account)
			}
		}
	}
	seed, err := kp.Seed()
	if err != nil {
		return nil, err
	}
	return &NKeyStorage{Seed: seed}, nil
}

func issueUserNKeys(ctx context.Context, storage logical.Storage, issue IssueUserStorage) error {
	_, err := addUserNkey(ctx, storage, issue.Operator, issue.Account, issue.User, issue.Algorithm)
	if err != nil {
		return err
	}
	log.Info().
		Str("operator", issue.Operator).Str("account", issue.Account).Str("user", issue.User).
		Msg("nkey assigned")
	return nil
}

func issueUserCreds(ctx context.Context, storage logical.Storage, params IssueUserParameters) (*IssuedCreds, error) {
	return signUserCreds(ctx, storage, false, params)
}

// signUserCreds signs user creds; with retiredSigner, users signed by the account key get its retired key while it is kept and can sign them.
func signUserCreds(ctx context.Context, storage logical.Storage, retiredSigner bool, params IssueUserParameters) (*IssuedCreds, error) {
	issue, err := readUserIssue(ctx, storage, params)
	if err != nil {
		return nil, fmt.Errorf("failed to read issue: %w", err)
	}
	if issue == nil {
		return nil, fmt.Errorf("issue not found")
	}

	useSigningKey := issue.UseSigningKey
	var seed []byte
	accountNkey, err := readAccountNkey(ctx, storage, NkeyParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
	})
	if err != nil {
		return nil, fmt.Errorf("could not read account nkey: %s", err)
	}
	if accountNkey == nil {
		log.Warn().
			Str("operator", issue.Operator).Str("account", issue.Account).Str("user", issue.User).
			Msgf("account nkey does not exist: %s - Cannot create jwt.", issue.Account)
		return nil, fmt.Errorf("account nkey does not exist: %s - Cannot create jwt.", issue.Account)
	}
	if useSigningKey == "" {
		seed = accountNkey.Seed
		if retiredSigner && accountNkey.Previous != nil {
			retired, err := seedAlgorithm(accountNkey.Previous.Seed)
			if err != nil {
				return nil, err
			}
			if canSign(retired, issue.Algorithm) {
				seed = accountNkey.Previous.Seed
			}
		}
	} else {
		signingNkey, err := readAccountSigningNkey(ctx, storage, NkeyParameters{
			Operator: issue.Operator,
			Account:  issue.Account,
			Signing:  useSigningKey,
		})
		if err != nil {
			return nil, fmt.Errorf("could not read signing nkey: %s", err)
		}
		if signingNkey == nil {
			log.Error().
				Str("operator", issue.Operator).Str("account", issue.Account).Str("user", issue.User).
				Msgf("account signing nkey does not exist: %s - Cannot create jwt.", useSigningKey)
			return nil, fmt.Errorf("account signing nkey does not exist: %s - Cannot create JWT", useSigningKey)
		}
		seed = signingNkey.Seed
	}
	signingKeyPair, err := nkeys.FromSeed(seed)
	if err != nil {
		return nil, err
	}
	defer signingKeyPair.Wipe()
	signingPublicKey, err := signingKeyPair.PublicKey()
	if err != nil {
		return nil, err
	}
	signingID, err := signingKeyPair.ID()
	if err != nil {
		return nil, err
	}
	accountID := accountNkey.AccountID
	if accountID == "" && useSigningKey == "" {
		// the signer is the account key, so its ID is the account's
		accountID = signingID
	}
	if accountID == "" {
		accountID, err = keyIDFromSeed(accountNkey.Seed)
		if err != nil {
			return nil, err
		}
	}

	// receive user nkey puplic key
	// to add subject
	data, err := readUserNkey(ctx, storage, NkeyParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
		User:     issue.User,
	})
	if err != nil {
		return nil, fmt.Errorf("could not read user nkey: %s", err)
	}
	if data == nil {
		return nil, fmt.Errorf("user nkey does not exist")
	}
	userKeyPair, err := nkeys.FromSeed(data.Seed)
	if err != nil {
		return nil, err
	}
	defer userKeyPair.Wipe()
	userPublicKey, err := userKeyPair.PublicKey()
	if err != nil {
		return nil, err
	}
	userSeed, err := userKeyPair.Seed()
	if err != nil {
		return nil, err
	}

	// servers look the account up by issuer_account whenever the signer is not the account ID's own key
	if signingID != accountID {
		issue.Claims.IssuerAccount = accountID
	}

	// a post-quantum public key subject becomes its ID on encode
	issue.Claims.ClaimsData.Subject = userPublicKey

	if issue.CredsTTL > 0 {
		issue.Claims.ClaimsData.Expires = time.Now().Add(time.Duration(issue.CredsTTL) * time.Second).Unix()
	}

	natsJwt, err := v1alpha1.Convert(&issue.Claims)
	if err != nil {
		return nil, fmt.Errorf("could not convert claims to nats jwt: %s", err)
	}
	token, err := natsJwt.Encode(signingKeyPair)
	if err != nil {
		return nil, fmt.Errorf("could not encode jwt: %s", err)
	}

	// format creds
	creds, err := jwt.FormatUserConfigWithKey(token, userSeed, signingPublicKey)
	if err != nil {
		return nil, fmt.Errorf("could not format user creds: %s", err)
	}

	return &IssuedCreds{
		jwt:   token,
		creds: string(creds),
	}, nil
}

func getUserIssuePath(operator string, account string, user string) string {
	return "issue/operator/" + operator + "/account/" + account + "/user/" + user
}

func createResponseIssueUserData(issue *IssueUserStorage) (*logical.Response, error) {
	data := &IssueUserData{
		Operator:      issue.Operator,
		Account:       issue.Account,
		User:          issue.User,
		Algorithm:     storedAlgorithm(issue.Algorithm),
		UseSigningKey: issue.UseSigningKey,
		Claims:        issue.Claims,
		CredsTTL:      issue.CredsTTL,
		Status:        issue.Status,
	}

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

func updateUserStatus(ctx context.Context, storage logical.Storage, issue *IssueUserStorage) {
	// account status
	nkey, err := readUserNkey(ctx, storage, NkeyParameters{
		Operator: issue.Operator,
		Account:  issue.Account,
		User:     issue.User,
	})
	if err == nil && nkey != nil {
		issue.Status.User.Nkey = true
		issue.Status.User.JWT = true
	} else {
		issue.Status.User.Nkey = false
		issue.Status.User.JWT = false
	}
}
