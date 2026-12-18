package natsbackend

import (
	"context"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/rs/zerolog/log"
)

func pathAccountJWT(b *NatsBackend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "jwt/operator/" + framework.GenericNameRegex("operator") + "/account/" + framework.GenericNameRegex("account") + "$",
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
					Callback: b.pathReadAccountJWT,
				},
			},
			HelpSynopsis:    `Reads account JWTs.`,
			HelpDescription: `Account JWTs are created through issue/operator/<operator>/account.`,
		},
		{
			Pattern: "jwt/operator/" + framework.GenericNameRegex("operator") + "/account/?$",
			Fields: map[string]*framework.FieldSchema{
				"operator": {
					Type:        framework.TypeString,
					Description: "operator identifier",
					Required:    false,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.pathListAccountJWT,
				},
			},
			HelpSynopsis:    `List account JWT's.`,
			HelpDescription: ``,
		},
	}
}

func (b *NatsBackend) pathReadAccountJWT(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params := jwtParams(data)

	jwt, err := readAccountJWT(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ReadingJWTFailedError), nil
	}

	if jwt == nil {
		return logical.ErrorResponse(JwtNotFoundError), nil
	}

	return createResponseJWTData(jwt)
}

func (b *NatsBackend) pathListAccountJWT(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params := jwtParams(data)

	entries, err := listAccountJWTs(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ListJWTsFailedError), nil
	}

	return logical.ListResponse(entries), nil
}

func readAccountJWT(ctx context.Context, storage logical.Storage, params JWTParameters) (*JWTStorage, error) {
	path := getAccountJWTPath(params.Operator, params.Account)
	return readJWT(ctx, storage, path)
}

func deleteAccountJWT(ctx context.Context, storage logical.Storage, params JWTParameters) error {
	path := getAccountJWTPath(params.Operator, params.Account)
	return deleteJWT(ctx, storage, path)
}

func addAccountJWT(ctx context.Context, storage logical.Storage, params JWTParameters) error {
	log.Info().
		Str("operator", params.Operator).Str("account", params.Account).
		Msg("create/update account jwt")

	return addJWT(ctx, storage, getAccountJWTPath(params.Operator, params.Account), params)
}

func listAccountJWTs(ctx context.Context, storage logical.Storage, params JWTParameters) ([]string, error) {
	path := getAccountJWTPath(params.Operator, "")
	return listJWTs(ctx, storage, path)
}

func getAccountJWTPath(operator string, account string) string {
	return "jwt/operator/" + operator + "/account/" + account
}
