package natsbackend

import (
	"context"

	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/rs/zerolog/log"
)

func pathUserNkey(b *NatsBackend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "nkey/operator/" + framework.GenericNameRegex("operator") + "/account/" + framework.GenericNameRegex("account") + "/user/" + framework.GenericNameRegex("user") + "$",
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
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.pathReadUserNkey,
				},
			},
			HelpSynopsis:    `Reads user Nkeys.`,
			HelpDescription: `User Nkeys are created through issue/operator/<operator>/account/<account>/user.`,
		},
		{
			Pattern: "nkey/operator/" + framework.GenericNameRegex("operator") + "/account/" + framework.GenericNameRegex("account") + "/user/?$",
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
					Callback: b.pathListUserNkeys,
				},
			},
			HelpSynopsis:    "pathRoleListHelpSynopsis",
			HelpDescription: "pathRoleListHelpDescription",
		},
	}
}

func (b *NatsBackend) pathReadUserNkey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params := nkeyParams(data)

	nkey, err := readUserNkey(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ReadingNkeyFailedError), nil
	}

	if nkey == nil {
		return logical.ErrorResponse(NkeyNotFoundError), nil
	}

	return createResponseNkeyData(nkey)
}

func (b *NatsBackend) pathListUserNkeys(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params := nkeyParams(data)

	entries, err := listUserNkeys(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ListNkeysFailedError), nil
	}

	return logical.ListResponse(entries), nil
}

func readUserNkey(ctx context.Context, storage logical.Storage, params NkeyParameters) (*NKeyStorage, error) {
	path := getUserNkeyPath(params.Operator, params.Account, params.User)
	return readNkey(ctx, storage, path)
}

func deleteUserNkey(ctx context.Context, storage logical.Storage, params NkeyParameters) error {
	path := getUserNkeyPath(params.Operator, params.Account, params.User)
	return deleteNkey(ctx, storage, path)
}

func addUserNkey(ctx context.Context, storage logical.Storage, operator string, account string, user string, algorithm string, imported *NKeyStorage) (bool, error) {
	log.Info().
		Str("operator", operator).Str("account", account).Str("user", user).
		Msg("create user nkey")

	path := getUserNkeyPath(operator, account, user)
	return addNkey(ctx, storage, path, nkeys.PrefixByteUser, algorithm, imported)
}

func listUserNkeys(ctx context.Context, storage logical.Storage, params NkeyParameters) ([]string, error) {
	path := getUserNkeyPath(params.Operator, params.Account, "")
	return listNkeys(ctx, storage, path)
}

func getUserNkeyPath(operator string, account string, user string) string {
	return "nkey/operator/" + operator + "/account/" + account + "/user/" + user
}
