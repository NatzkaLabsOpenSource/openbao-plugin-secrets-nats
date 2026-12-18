package natsbackend

import (
	"context"

	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/rs/zerolog/log"
)

func pathAccountNkey(b *NatsBackend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "nkey/operator/" + framework.GenericNameRegex("operator") + "/account/" + framework.GenericNameRegex("account") + "$",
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
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.pathReadAccountNkey,
				},
			},
			HelpSynopsis:    `Reads account Nkeys.`,
			HelpDescription: `Account Nkeys are created through issue/operator/<operator>/account.`,
		},
		{
			Pattern: "nkey/operator/" + framework.GenericNameRegex("operator") + "/account/?$",
			Fields: map[string]*framework.FieldSchema{
				"operator": {
					Type:        framework.TypeString,
					Description: "operator identifier",
					Required:    false,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.pathListAccountNkeys,
				},
			},
			HelpSynopsis:    "pathRoleListHelpSynopsis",
			HelpDescription: "pathRoleListHelpDescription",
		},
	}
}

func (b *NatsBackend) pathReadAccountNkey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params := nkeyParams(data)

	nkey, err := readAccountNkey(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ReadingNkeyFailedError), nil
	}

	if nkey == nil {
		return logical.ErrorResponse(NkeyNotFoundError), nil
	}

	return createResponseNkeyData(nkey)
}

func (b *NatsBackend) pathListAccountNkeys(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params := nkeyParams(data)

	entries, err := listAccountNkeys(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ListNkeysFailedError), nil
	}

	return logical.ListResponse(entries), nil
}

func readAccountNkey(ctx context.Context, storage logical.Storage, params NkeyParameters) (*NKeyStorage, error) {
	path := getAccountNkeyPath(params.Operator, params.Account)
	return readNkey(ctx, storage, path)
}

func deleteAccountNkey(ctx context.Context, storage logical.Storage, params NkeyParameters) error {
	path := getAccountNkeyPath(params.Operator, params.Account)
	return deleteNkey(ctx, storage, path)
}

func addAccountNkey(ctx context.Context, storage logical.Storage, operator string, account string, algorithm string, imported *NKeyStorage) (bool, error) {
	log.Info().
		Str("operator", operator).Str("account", account).
		Msg("create account nkey")

	path := getAccountNkeyPath(operator, account)
	return addNkey(ctx, storage, path, nkeys.PrefixByteAccount, algorithm, imported)
}

func listAccountNkeys(ctx context.Context, storage logical.Storage, params NkeyParameters) ([]string, error) {
	path := getAccountNkeyPath(params.Operator, "")
	return listNkeys(ctx, storage, path)
}

func getAccountNkeyPath(operator string, account string) string {
	return "nkey/operator/" + operator + "/account/" + account
}
