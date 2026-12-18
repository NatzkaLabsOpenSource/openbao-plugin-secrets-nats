package natsbackend

import (
	"context"

	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/rs/zerolog/log"
)

func pathAccountSigningNkey(b *NatsBackend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "nkey/operator/" + framework.GenericNameRegex("operator") + "/account/" + framework.GenericNameRegex("account") + "/signing/" + framework.GenericNameRegex("signing") + "$",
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
				"signing": {
					Type:        framework.TypeString,
					Description: "signing identifier",
					Required:    false,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.pathReadAccountSigningNkey,
				},
			},
			HelpSynopsis:    `Reads account signing Nkeys.`,
			HelpDescription: `Account signing Nkeys are created through the signingKeys of issue/operator/<operator>/account.`,
		},
		{
			Pattern: "nkey/operator/" + framework.GenericNameRegex("operator") + "/account/" + framework.GenericNameRegex("account") + "/signing/?$",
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
					Callback: b.pathListAccountSigningNkeys,
				},
			},
			HelpSynopsis:    "pathRoleListHelpSynopsis",
			HelpDescription: "pathRoleListHelpDescription",
		},
	}
}

func (b *NatsBackend) pathReadAccountSigningNkey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params := nkeyParams(data)

	nkey, err := readAccountSigningNkey(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ReadingNkeyFailedError), nil
	}

	if nkey == nil {
		return logical.ErrorResponse(NkeyNotFoundError), nil
	}

	return createResponseNkeyData(nkey)
}

func (b *NatsBackend) pathListAccountSigningNkeys(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params := nkeyParams(data)

	entries, err := listAccountSigningNkeys(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ListNkeysFailedError), nil
	}

	return logical.ListResponse(entries), nil
}

func readAccountSigningNkey(ctx context.Context, storage logical.Storage, params NkeyParameters) (*NKeyStorage, error) {
	path := getAccountSigningNkeyPath(params.Operator, params.Account, params.Signing)
	return readNkey(ctx, storage, path)
}

func deleteAccountSigningNkey(ctx context.Context, storage logical.Storage, params NkeyParameters) error {
	path := getAccountSigningNkeyPath(params.Operator, params.Account, params.Signing)
	return deleteNkey(ctx, storage, path)
}

func addAccountSigningNkey(ctx context.Context, storage logical.Storage, operator string, account string, signing string, algorithm string) (bool, error) {
	log.Info().
		Str("operator", operator).Str("account", account).Str("signing", signing).
		Msg("create account signing nkey")

	path := getAccountSigningNkeyPath(operator, account, signing)
	return addNkey(ctx, storage, path, nkeys.PrefixByteAccount, algorithm, nil)
}

func listAccountSigningNkeys(ctx context.Context, storage logical.Storage, params NkeyParameters) ([]string, error) {
	path := getAccountSigningNkeyPath(params.Operator, params.Account, "")
	return listNkeys(ctx, storage, path)
}

func getAccountSigningNkeyPath(operator string, account string, signing string) string {
	return "nkey/operator/" + operator + "/account/" + account + "/signing/" + signing
}
