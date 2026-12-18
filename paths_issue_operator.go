package natsbackend

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/locksutil"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/rs/zerolog/log"

	accountv1 "github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/claims/account/v1alpha1"
	"github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/claims/common"
	operatorv1 "github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/claims/operator/v1alpha1"
	userv1 "github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/claims/user/v1alpha1"
	"github.com/NatzkaLabsOpenSource/openbao-plugin-secrets-nats/pkg/stm"
)

type IssueOperatorStorage struct {
	Operator            string                    `json:"operator"`
	Algorithm           string                    `json:"algorithm,omitempty"`
	CreateSystemAccount bool                      `json:"createSystemAccount"`
	SyncAccountServer   bool                      `json:"syncAccountServer"`
	Claims              operatorv1.OperatorClaims `json:"claims"`
	TLSCACert           string                    `json:"tlsCaCert,omitempty"`
	TLSClientCert       string                    `json:"tlsClientCert,omitempty"`
	TLSClientKey        string                    `json:"tlsClientKey,omitempty"`
	TLSFirst            bool                      `json:"tlsFirst,omitempty"`
}

// IssueOperatorParameters
// +k8s:deepcopy-gen=true
type IssueOperatorParameters struct {
	Operator            string                    `json:"operator"`
	Algorithm           string                    `json:"algorithm,omitempty"`
	ImportSeed          string                    `json:"importSeed,omitempty"`
	CreateSystemAccount bool                      `json:"createSystemAccount,omitempty"`
	SyncAccountServer   bool                      `json:"syncAccountServer,omitempty"`
	Claims              operatorv1.OperatorClaims `json:"claims,omitempty"`
	TLSCACert           string                    `json:"tlsCaCert,omitempty"`
	TLSClientCert       string                    `json:"tlsClientCert,omitempty"`
	TLSClientKey        string                    `json:"tlsClientKey,omitempty"`
	TLSFirst            bool                      `json:"tlsFirst,omitempty"`
}

func issueOperatorParams(data *framework.FieldData) (IssueOperatorParameters, error) {
	params := IssueOperatorParameters{
		Operator:            get[string](data, "operator"),
		Algorithm:           get[string](data, "algorithm"),
		ImportSeed:          get[string](data, "importSeed"),
		CreateSystemAccount: get[bool](data, "createSystemAccount"),
		SyncAccountServer:   get[bool](data, "syncAccountServer"),
		TLSCACert:           get[string](data, "tlsCaCert"),
		TLSClientCert:       get[string](data, "tlsClientCert"),
		TLSClientKey:        get[string](data, "tlsClientKey"),
		TLSFirst:            get[bool](data, "tlsFirst"),
	}
	err := stm.MapToStruct(get[map[string]interface{}](data, "claims"), &params.Claims)
	return params, err
}

// IssueOperatorData is the read response. tlsClientKey is write-only and never returned.
type IssueOperatorData struct {
	Operator            string                    `json:"operator"`
	Algorithm           string                    `json:"algorithm"`
	CreateSystemAccount bool                      `json:"createSystemAccount"`
	SyncAccountServer   bool                      `json:"syncAccountServer"`
	Claims              operatorv1.OperatorClaims `json:"claims"`
	Status              IssueOperatorStatus       `json:"status"`
	TLSCACert           string                    `json:"tlsCaCert,omitempty"`
	TLSClientCert       string                    `json:"tlsClientCert,omitempty"`
	TLSFirst            bool                      `json:"tlsFirst,omitempty"`
}

type IssueOperatorStatus struct {
	Operator          IssueStatus        `json:"operator"`
	SystemAccount     IssueStatus        `json:"systemAccount"`
	SystemAccountUser IssueStatus        `json:"systemAccountUser"`
	PreviousKey       *PreviousKeyStatus `json:"previousKey,omitempty"`
}

type IssueStatus struct {
	Nkey bool `json:"nkey"`
	JWT  bool `json:"jwt"`
}

func pathOperatorIssue(b *NatsBackend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "issue/operator/" + framework.GenericNameRegex("operator") + "$",
			Fields: map[string]*framework.FieldSchema{
				"operator": {
					Type:        framework.TypeString,
					Description: "operator identifier",
					Required:    false,
				},
				"algorithm": {
					Type:        framework.TypeString,
					Description: "Key algorithm: ed25519, mldsa44, mldsa65 or mldsa87. Required on create, cannot be changed.",
					Required:    false,
				},
				"importSeed": {
					Type:        framework.TypeString,
					Description: "Operator seed to import instead of generating a key. Only on create; on update it must match the stored key.",
					Required:    false,
				},
				"createSystemAccount": {
					Type:        framework.TypeBool,
					Description: "Create system account (default: false)",
					Required:    false,
				},
				"claims": {
					Type:        framework.TypeMap,
					Description: "Operator claims (jwt.OperatorClaims from github.com/nats-io/jwt/v2)",
					Required:    false,
				},
				"syncAccountServer": {
					Type:        framework.TypeBool,
					Description: "Sync account jwt's with account server",
					Required:    false,
				},
				"tlsCaCert": {
					Type:        framework.TypeString,
					Description: "PEM-encoded CA certificate for verifying the account server's TLS certificate",
					Required:    false,
				},
				"tlsClientCert": {
					Type:        framework.TypeString,
					Description: "PEM-encoded client certificate for mTLS authentication to the account server",
					Required:    false,
				},
				"tlsClientKey": {
					Type:        framework.TypeString,
					Description: "PEM-encoded client private key for mTLS authentication to the account server",
					Required:    false,
				},
				"tlsFirst": {
					Type:        framework.TypeBool,
					Description: "Perform TLS handshake before NATS protocol exchange (required when server uses handshake_first)",
					Required:    false,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.pathAddOperatorIssue,
				},
				logical.UpdateOperation: &framework.PathOperation{
					Callback: b.pathAddOperatorIssue,
				},
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.pathReadOperatorIssue,
				},
				logical.DeleteOperation: &framework.PathOperation{
					Callback: b.pathDeleteOperatorIssue,
				},
			},
			HelpSynopsis:    `Manages operator issueing.`,
			HelpDescription: ``,
		},
		{
			Pattern: "issue/operator/?$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.pathListOperatorIssues,
				},
			},
			HelpSynopsis:    "pathRoleListHelpSynopsis",
			HelpDescription: "pathRoleListHelpDescription",
		},
	}

}

func (b *NatsBackend) pathAddOperatorIssue(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params, err := issueOperatorParams(data)
	if err != nil {
		return logical.ErrorResponse(DecodeFailedError), logical.ErrInvalidRequest
	}
	if params.ImportSeed != "" {
		b.importLock.Lock()
		defer b.importLock.Unlock()
	}
	defer locksutil.LockWithUnlock(b.locks, params.Operator)()

	err = addOperatorIssue(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(AddingIssueFailedError + ":" + err.Error()), nil
	}
	return nil, nil
}

func (b *NatsBackend) pathReadOperatorIssue(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params, err := issueOperatorParams(data)
	if err != nil {
		return logical.ErrorResponse(DecodeFailedError), logical.ErrInvalidRequest
	}

	issue, err := readOperatorIssue(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ReadingIssueFailedError), nil
	}

	if issue == nil {
		return logical.ErrorResponse(IssueNotFoundError), nil
	}

	status := getIssueOperatorStatus(ctx, req.Storage, issue)
	return createResponseIssueOperatorData(issue, status)
}

func (b *NatsBackend) pathListOperatorIssues(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	entries, err := listOperatorIssues(ctx, req.Storage)
	if err != nil {
		return logical.ErrorResponse(ListIssuesFailedError), nil
	}

	return logical.ListResponse(entries), nil
}

func (b *NatsBackend) pathDeleteOperatorIssue(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params, err := issueOperatorParams(data)
	if err != nil {
		return logical.ErrorResponse(DecodeFailedError), logical.ErrInvalidRequest
	}
	defer locksutil.LockWithUnlock(b.locks, params.Operator)()

	// delete issue and all related nkeys and jwt
	err = deleteOperatorIssue(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(DeleteIssueFailedError), nil
	}
	return nil, nil

}
func addOperatorIssue(ctx context.Context, storage logical.Storage, params IssueOperatorParameters) error {
	log.Info().
		Str("operator", params.Operator).
		Msgf("issue operator")

	// store issue
	issue, keyChanged, err := storeOperatorIssue(ctx, storage, params)
	if err != nil {
		return err
	}

	err = refreshOperator(ctx, storage, issue, keyChanged)
	if err != nil {
		return err
	}

	return refreshAccountResolvers(ctx, storage, issue)
}

func refreshAccountResolvers(ctx context.Context, storage logical.Storage, issue *IssueOperatorStorage) error {
	if !issue.SyncAccountServer || issue.Claims.AccountServerURL == "" {
		log.Info().Msgf("%s: account server sync disabled", issue.Operator)
		return nil
	}

	pushUser, err := readUserIssue(ctx, storage, IssueUserParameters{
		Operator: issue.Operator,
		Account:  DefaultSysAccountName,
		User:     DefaultPushUser,
	})
	if err != nil {
		return err
	}
	if pushUser != nil {
		if pushUser.Status.User.Nkey {
			accounts, err := listAccountIssues(ctx, storage, issue.Operator)
			if err != nil {
				return err
			}
			for _, account := range accounts {
				err = refreshAccountResolverPush(ctx, storage, &IssueAccountStorage{
					Operator: issue.Operator,
					Account:  account,
				})
				if err != nil {
					return err
				}
			}
		} else {
			// todo warning push user does not exist
			log.Warn().Str("operator", issue.Operator).Msg("cannot refresh account resolvers, push user has no NKey yet")
		}
	} else {
		// todo warning does not exist
		log.Warn().Str("operator", issue.Operator).Msg("cannot refresh account resolvers, push user does not exist")
	}

	return nil
}

// refreshOperator creates missing nkeys and re-signs the JWT; keyChanged reports a key stored with the issue.
func refreshOperator(ctx context.Context, storage logical.Storage, issue *IssueOperatorStorage, keyChanged bool) error {

	// create nkey and signing nkeys
	err := issueOperatorNkeys(ctx, storage, *issue, keyChanged)
	if err != nil {
		return err
	}

	// create jwt
	err = issueOperatorJWT(ctx, storage, *issue)
	if err != nil {
		return err
	}

	if issue.CreateSystemAccount {
		// create system account
		err := issueSystemAccount(ctx, storage, *issue)
		if err != nil {
			return err
		}
	}
	return nil
}

func readOperatorIssue(ctx context.Context, storage logical.Storage, params IssueOperatorParameters) (*IssueOperatorStorage, error) {
	path := getOperatorIssuePath(params.Operator)
	return getFromStorage[IssueOperatorStorage](ctx, storage, path)
}

func listOperatorIssues(ctx context.Context, storage logical.Storage) ([]string, error) {
	path := getOperatorIssuePath("")
	return listIssues(ctx, storage, path)
}

func deleteOperatorIssue(ctx context.Context, storage logical.Storage, params IssueOperatorParameters) error {
	// get stored signing keys
	issue, err := readOperatorIssue(ctx, storage, params)
	if err != nil {
		return err
	}
	if issue == nil {
		// nothing to delete
		return nil
	}

	// delete operator nkey
	nkey := NkeyParameters{
		Operator: issue.Operator,
	}
	err = deleteOperatorNkey(ctx, storage, nkey)
	if err != nil {
		return err
	}

	// delete operator siginig nkeys
	for _, signingKey := range common.SigningKeyNames(issue.Claims.SigningKeys) {
		nkey := NkeyParameters{
			Operator: issue.Operator,
			Signing:  signingKey,
		}
		err := deleteOperatorSigningNkey(ctx, storage, nkey)
		if err != nil {
			return err
		}
	}

	// if generated, delete system account
	if issue.CreateSystemAccount {
		err := deleteUserIssue(ctx, storage, IssueUserParameters{
			Operator: issue.Operator,
			Account:  DefaultSysAccountName,
			User:     DefaultPushUser,
		})
		if err != nil {
			return err
		}

		err = deleteAccountIssue(ctx, storage, IssueAccountParameters{
			Operator: issue.Operator,
			Account:  DefaultSysAccountName,
		})
		if err != nil {
			return err
		}
	}

	// delete operator jwt
	jwt := JWTParameters{
		Operator: issue.Operator,
	}
	err = deleteOperatorJWT(ctx, storage, jwt)
	if err != nil {
		return err
	}

	// delete operator issue
	path := getOperatorIssuePath(params.Operator)
	return deleteFromStorage(ctx, storage, path)
}

func storeOperatorIssue(ctx context.Context, storage logical.Storage, params IssueOperatorParameters) (*IssueOperatorStorage, bool, error) {
	path := getOperatorIssuePath(params.Operator)

	issue, err := getFromStorage[IssueOperatorStorage](ctx, storage, path)
	if err != nil {
		return nil, false, err
	}
	exists := issue != nil
	if !exists {
		issue = &IssueOperatorStorage{}
	}

	algorithm, rotate, err := resolveEntityAlgorithm(params.Algorithm, issue.Algorithm, exists, "operator", false)
	if err != nil {
		return nil, false, err
	}
	keyAlgorithm := algorithm
	if rotate {
		keyAlgorithm = storedAlgorithm(issue.Algorithm)
		if params.ImportSeed != "" {
			return nil, false, errors.New("operator: importSeed cannot be combined with an algorithm change")
		}
	}
	signingKeys, err := resolveSigningKeys(params.Claims.SigningKeys, issue.Claims.SigningKeys, "operator")
	if err != nil {
		return nil, false, err
	}
	for _, sk := range signingKeys {
		if !canSign(algorithm, sk.Algorithm) {
			return nil, false, fmt.Errorf(
				"an %s operator cannot have %s signing key %s",
				algorithm, sk.Algorithm, sk.Name,
			)
		}
	}
	err = checkStoredOperatorKeys(ctx, storage, params.Operator, keyAlgorithm, signingKeys)
	if err != nil {
		return nil, false, err
	}
	err = checkStoredAccounts(ctx, storage, params.Operator, algorithm, signingKeys)
	if err != nil {
		return nil, false, err
	}
	if params.CreateSystemAccount {
		err = checkNewSystemAccount(ctx, storage, params.Operator, algorithm)
		if err != nil {
			return nil, false, err
		}
	}
	key, err := operatorImport(ctx, storage, params, algorithm)
	if err != nil {
		return nil, false, err
	}
	if rotate {
		key, err = rotatedKey(ctx, storage, getOperatorNkeyPath(params.Operator), nkeys.PrefixByteOperator, algorithm)
		if err != nil {
			return nil, false, err
		}
	}

	if exists {
		requested := common.SigningKeyNames(signingKeys)
		for _, signingKey := range common.SigningKeyNames(issue.Claims.SigningKeys) {
			if slices.Contains(requested, signingKey) {
				continue
			}
			accounts, err := accountsUsingSigningKey(ctx, storage, params.Operator, signingKey)
			if err != nil {
				return nil, false, err
			}
			if len(accounts) > 0 {
				return nil, false, fmt.Errorf(
					"operator signing key %s is used by accounts: %s",
					signingKey, strings.Join(accounts, ", "),
				)
			}
		}

		// delete removed signing keys
		for _, signingKey := range common.SigningKeyNames(issue.Claims.SigningKeys) {
			if !slices.Contains(requested, signingKey) {
				p := NkeyParameters{
					Operator: params.Operator,
					Signing:  signingKey,
				}
				err := deleteOperatorSigningNkey(ctx, storage, p)
				if err != nil {
					return nil, false, err
				}
			}
		}
	}

	issue.Claims = params.Claims
	issue.Claims.SigningKeys = signingKeys
	issue.Operator = params.Operator
	issue.Algorithm = algorithm
	issue.CreateSystemAccount = params.CreateSystemAccount
	issue.SyncAccountServer = params.SyncAccountServer
	issue.TLSCACert = params.TLSCACert
	issue.TLSClientCert = params.TLSClientCert
	issue.TLSClientKey = params.TLSClientKey
	issue.TLSFirst = params.TLSFirst
	err = storeTogether(ctx, storage, issueWrites(path, issue, getOperatorNkeyPath(params.Operator), key)...)
	if err != nil {
		return nil, false, err
	}
	return issue, key != nil, nil
}

func checkStoredOperatorKeys(ctx context.Context, storage logical.Storage, operator string, algorithm string, signingKeys []common.SigningKey) error {
	err := checkStoredKey(ctx, storage, getOperatorNkeyPath(operator), algorithm)
	if err != nil {
		return err
	}
	for _, sk := range signingKeys {
		path := getOperatorSigningNkeyPath(operator, sk.Name)
		err := checkStoredKey(ctx, storage, path, sk.Algorithm)
		if err != nil {
			return err
		}
	}
	return nil
}

// checkStoredAccounts fails when the operator cannot sign its stored accounts, including ones stored before it.
func checkStoredAccounts(ctx context.Context, storage logical.Storage, operator string, algorithm string, signingKeys []common.SigningKey) error {
	accounts, err := listAccountIssues(ctx, storage, operator)
	if err != nil {
		return err
	}
	for _, name := range accounts {
		account, err := readAccountIssue(ctx, storage, IssueAccountParameters{
			Operator: operator,
			Account:  name,
		})
		if err != nil || account == nil {
			return err
		}
		// a signing key not listed yet can only be added with an algorithm the operator key can sign
		signer := algorithm
		if sk, ok := common.FindSigningKey(signingKeys, account.UseSigningKey); ok {
			signer = sk.Algorithm
		}
		err = checkSigner(signer, "operator", account.Algorithm, "account "+name, account.Claims.SigningKeys)
		if err != nil {
			return err
		}
	}
	return nil
}

// checkNewSystemAccount fails when the sys account that createSystemAccount would create fails its own checks.
func checkNewSystemAccount(ctx context.Context, storage logical.Storage, operator string, algorithm string) error {
	sys, err := readAccountIssue(ctx, storage, IssueAccountParameters{
		Operator: operator,
		Account:  DefaultSysAccountName,
	})
	if err != nil || sys != nil {
		return err
	}
	err = checkStoredKey(ctx, storage, getAccountNkeyPath(operator, DefaultSysAccountName), algorithm)
	if err != nil {
		return err
	}
	return checkStoredUsers(ctx, storage, operator, DefaultSysAccountName, algorithm, nil)
}

// operatorImport checks params.ImportSeed and returns the key to store when the operator has none yet.
func operatorImport(ctx context.Context, storage logical.Storage, params IssueOperatorParameters, algorithm string) (*NKeyStorage, error) {
	if params.ImportSeed == "" {
		return nil, nil
	}
	kp, err := parseImportSeed(params.ImportSeed, nkeys.PrefixByteOperator, algorithm)
	if err != nil {
		return nil, err
	}
	defer kp.Wipe()

	stored, err := readOperatorNkey(ctx, storage, NkeyParameters{Operator: params.Operator})
	if err != nil {
		return nil, err
	}
	if stored != nil {
		return nil, checkImportedSeed(kp, stored, "operator")
	}

	id, err := kp.ID()
	if err != nil {
		return nil, err
	}
	operators, err := listOperatorNkeys(ctx, storage)
	if err != nil {
		return nil, err
	}
	for _, operator := range operators {
		nkey, err := readOperatorNkey(ctx, storage, NkeyParameters{Operator: operator})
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
			return nil, fmt.Errorf("importSeed is already the key of operator %s", operator)
		}
	}
	seed, err := kp.Seed()
	if err != nil {
		return nil, err
	}
	return &NKeyStorage{Seed: seed}, nil
}

func issueOperatorNkeys(ctx context.Context, storage logical.Storage, issue IssueOperatorStorage, keyChanged bool) error {
	created, err := addOperatorNkey(ctx, storage, issue.Operator, issue.Algorithm)
	if err != nil {
		return err
	}
	refreshAccounts := created || keyChanged

	// issue operator siginig nkeys
	for _, signingKey := range issue.Claims.SigningKeys {
		created, err := addOperatorSigningNkey(ctx, storage, issue.Operator, signingKey.Name, signingKey.Algorithm)
		if err != nil {
			return err
		}
		refreshAccounts = refreshAccounts || created
	}

	if refreshAccounts {
		// force update of all existing accounts
		// so they can use the new operator nkey to sign their jwt
		log.Info().Str("operator", issue.Operator).Msg("managed nkeys modified, all accounts will be updated")
		err = updateAccountIssues(ctx, storage, issue)
		if err != nil {
			log.Err(err).Str("operator", issue.Operator).Msg("failed to update accounts")
			return err
		}
	}

	log.Info().
		Str("operator", issue.Operator).Msgf("nkey assigned")

	return nil
}

func issueOperatorJWT(ctx context.Context, storage logical.Storage, issue IssueOperatorStorage) error {
	// receive operator nkey and puplic key
	data, err := readOperatorNkey(ctx, storage, NkeyParameters{
		Operator: issue.Operator,
	})
	if err != nil {
		return fmt.Errorf("could not read operator nkey: %s", err)
	}
	if data == nil {
		return fmt.Errorf("operator nkey does not exist")
	}
	operatorKeyPair, err := nkeys.FromSeed(data.Seed)
	if err != nil {
		return err
	}
	defer operatorKeyPair.Wipe()
	operatorPublicKey, err := operatorKeyPair.PublicKey()
	if err != nil {
		return err
	}

	sysAccountID, err := readAccountID(ctx, storage, issue.Operator, DefaultSysAccountName)
	if err != nil {
		return fmt.Errorf("could not read system account ID: %s", err)
	}

	// receive public keys of signing keys
	var signingPublicKeys jwt.StringList
	for _, signingKey := range common.SigningKeyNames(issue.Claims.SigningKeys) {
		data, err := readOperatorSigningNkey(ctx, storage, NkeyParameters{
			Operator: issue.Operator,
			Signing:  signingKey,
		})
		if err != nil {
			return err
		}
		if data == nil {
			log.Warn().
				Str("operator", issue.Operator).
				Msgf("signing nkey does not exist: %s - Cannot create jwt.", signingKey)
			continue
		}
		signingKeyPair, err := nkeys.FromSeed(data.Seed)
		if err != nil {
			return err
		}
		signingPublicKey, err := signingKeyPair.PublicKey()
		signingKeyPair.Wipe()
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

	// a post-quantum public key subject becomes its ID on encode
	issue.Claims.ClaimsData.Subject = operatorPublicKey
	issue.Claims.Operator.SystemAccount = sysAccountID
	natsJwt := operatorv1.Convert(&issue.Claims)
	natsJwt.SigningKeys = signingPublicKeys
	token, err := natsJwt.Encode(operatorKeyPair)
	if err != nil {
		return fmt.Errorf("could not encode operator jwt: %s", err)
	}

	// store operator jwt
	err = addOperatorJWT(ctx, storage, JWTParameters{
		Operator: issue.Operator,
		JWTStorage: JWTStorage{
			JWT: token,
		},
	})
	if err != nil {
		return err
	}

	log.Info().
		Str("operator", issue.Operator).
		Msgf("jwt created/updated")
	return nil
}

// issueSystemAccount creates the system account and its push user if missing; existing ones are left untouched.
func issueSystemAccount(ctx context.Context, storage logical.Storage, issue IssueOperatorStorage) error {
	sys, err := readAccountIssue(ctx, storage, IssueAccountParameters{
		Operator: issue.Operator,
		Account:  DefaultSysAccountName,
	})
	if err != nil {
		return err
	}
	if sys != nil {
		return issueSystemAccountUser(ctx, storage, issue)
	}

	_, err = addAccountIssue(ctx, storage, IssueAccountParameters{
		Operator:  issue.Operator,
		Account:   DefaultSysAccountName,
		Algorithm: issue.Algorithm,
		Claims: accountv1.AccountClaims{
			Account: accountv1.Account{
				Imports: []accountv1.Import{},
				Exports: []accountv1.Export{
					{
						Name:                 "account-monitoring-services",
						Subject:              "$SYS.REQ.ACCOUNT.*.*",
						Type:                 "Service",
						ResponseType:         jwt.ResponseTypeStream,
						AccountTokenPosition: 4,
						Info: common.Info{
							Description: `Request account specific monitoring services for: SUBSZ, CONNZ, LEAFZ, JSZ and INFO`,
							InfoURL:     "https://docs.nats.io/nats-server/configuration/sys_accounts",
						},
					},
					{
						Name:                 "account-monitoring-streams",
						Subject:              "$SYS.ACCOUNT.*.>",
						Type:                 "Stream",
						AccountTokenPosition: 3,
						Info: common.Info{
							Description: `Account specific monitoring stream`,
							InfoURL:     "https://docs.nats.io/nats-server/configuration/sys_accounts",
						},
					},
				},
				Limits: accountv1.OperatorLimits{
					NatsLimits: common.NatsLimits{
						Subs:    -1,
						Data:    -1,
						Payload: -1,
					},
					AccountLimits: accountv1.AccountLimits{
						Imports:         -1,
						Exports:         -1,
						WildcardExports: true,
						Conn:            -1,
						LeafNodeConn:    -1,
					},
				},
				DefaultPermissions: common.Permissions{
					Pub: common.Permission{
						Allow: []string{},
						Deny:  []string{},
					},
					Sub: common.Permission{
						Allow: []string{},
						Deny:  []string{},
					},
				},
			},
		},
	})
	if err != nil {
		return err
	}

	return issueSystemAccountUser(ctx, storage, issue)
}

func issueSystemAccountUser(ctx context.Context, storage logical.Storage, issue IssueOperatorStorage) error {
	user, err := readUserIssue(ctx, storage, IssueUserParameters{Operator: issue.Operator, Account: DefaultSysAccountName, User: DefaultPushUser})
	if err != nil || user != nil {
		return err
	}
	sys, err := readAccountIssue(ctx, storage, IssueAccountParameters{
		Operator: issue.Operator,
		Account:  DefaultSysAccountName,
	})
	if err != nil || sys == nil {
		return err
	}

	err = addUserIssue(ctx, storage, IssueUserParameters{
		Operator:  issue.Operator,
		Account:   DefaultSysAccountName,
		User:      DefaultPushUser,
		Algorithm: storedAlgorithm(sys.Algorithm),
		Claims: userv1.UserClaims{
			User: userv1.User{
				UserPermissionLimits: userv1.UserPermissionLimits{
					Permissions: common.Permissions{
						Pub: common.Permission{Allow: []string{"$SYS.REQ.CLAIMS.LIST", "$SYS.REQ.CLAIMS.UPDATE", "$SYS.REQ.CLAIMS.DELETE"}},
						Sub: common.Permission{Allow: []string{"_INBOX.>"}},
					},
					Limits: userv1.Limits{
						NatsLimits: common.NatsLimits{Subs: -1, Data: -1, Payload: -1},
					},
				},
			},
		},
	})
	return err
}

func updateAccountIssues(ctx context.Context, storage logical.Storage, issue IssueOperatorStorage) error {
	accounts, err := listAccountIssues(ctx, storage, issue.Operator)
	if err != nil {
		return err
	}

	var errs []error
	for _, account := range accounts {
		acc, err := readAccountIssue(ctx, storage, IssueAccountParameters{
			Operator: issue.Operator,
			Account:  account,
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("account %s: %w", account, err))
			continue
		}
		if acc == nil {
			continue
		}
		err = refreshAccount(ctx, storage, acc, false)
		if err != nil {
			errs = append(errs, fmt.Errorf("account %s: %w", account, err))
		}
	}
	return errors.Join(errs...)
}

func getOperatorIssuePath(operator string) string {
	return "issue/operator/" + operator
}

func getIssueOperatorStatus(ctx context.Context, storage logical.Storage, issue *IssueOperatorStorage) *IssueOperatorStatus {
	var status IssueOperatorStatus

	// operator status
	nkey, err := readOperatorNkey(ctx, storage, NkeyParameters{
		Operator: issue.Operator,
	})
	if err == nil && nkey != nil {
		status.Operator.Nkey = true
		status.PreviousKey, _ = retiredKeyStatus(nkey)
		if status.PreviousKey != nil {
			status.PreviousKey.UsedBy, _ = accountsUsingRetiredOperatorKey(ctx, storage, issue.Operator, status.PreviousKey.ID)
		}
	}
	jwt, err := readOperatorJWT(ctx, storage, JWTParameters{
		Operator: issue.Operator,
	})
	if err == nil && jwt != nil {
		status.Operator.JWT = true
	}

	// sys account status
	nkey, err = readAccountNkey(ctx, storage, NkeyParameters{
		Operator: issue.Operator,
		Account:  DefaultSysAccountName,
	})
	if err == nil && nkey != nil {
		status.SystemAccount.Nkey = true

	}
	jwt, err = readAccountJWT(ctx, storage, JWTParameters{
		Operator: issue.Operator,
		Account:  DefaultSysAccountName,
	})
	if err == nil && jwt != nil {
		status.SystemAccount.JWT = true
	}

	// sys account user status
	nkey, err = readUserNkey(ctx, storage, NkeyParameters{
		Operator: issue.Operator,
		Account:  DefaultSysAccountName,
		User:     DefaultPushUser,
	})
	if err == nil && nkey != nil {
		status.SystemAccountUser.Nkey = true
	}
	user, err := readUserIssue(ctx, storage, IssueUserParameters{
		Operator: issue.Operator,
		Account:  DefaultSysAccountName,
		User:     DefaultPushUser,
	})
	if err == nil && user != nil {
		status.SystemAccountUser.JWT = true
	}
	return &status
}

func createResponseIssueOperatorData(issue *IssueOperatorStorage, status *IssueOperatorStatus) (*logical.Response, error) {
	data := &IssueOperatorData{
		Operator:            issue.Operator,
		Algorithm:           storedAlgorithm(issue.Algorithm),
		CreateSystemAccount: issue.CreateSystemAccount,
		SyncAccountServer:   issue.SyncAccountServer,
		Claims:              issue.Claims,
		Status:              *status,
		TLSCACert:           issue.TLSCACert,
		TLSClientCert:       issue.TLSClientCert,
		TLSFirst:            issue.TLSFirst,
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
