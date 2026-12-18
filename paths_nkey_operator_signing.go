package natsbackend

import (
	"context"

	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/rs/zerolog/log"
)

func pathOperatorSigningNkey(b *NatsBackend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "nkey/operator/" + framework.GenericNameRegex("operator") + "/signing/" + framework.GenericNameRegex("signing") + "$",
			Fields: map[string]*framework.FieldSchema{
				"operator": {
					Type:        framework.TypeString,
					Description: "operator identifier",
					Required:    false,
				},
				"signing": {
					Type:        framework.TypeString,
					Description: "signing key identifier",
					Required:    false,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.pathReadOperatorSigningNkey,
				},
			},
			HelpSynopsis:    `Reads operator signing Nkeys.`,
			HelpDescription: `Operator signing Nkeys are created through the signingKeys of issue/operator.`,
		},
		{
			Pattern: "nkey/operator/" + framework.GenericNameRegex("operator") + "/signing/?$",
			Fields: map[string]*framework.FieldSchema{
				"operator": {
					Type:        framework.TypeString,
					Description: "operator identifier",
					Required:    false,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.pathListOperatorSigningNkeys,
				},
			},
			HelpSynopsis:    "pathRoleListHelpSynopsis",
			HelpDescription: "pathRoleListHelpDescription",
		},
	}
}

func (b *NatsBackend) pathReadOperatorSigningNkey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params := nkeyParams(data)

	nkey, err := readOperatorSigningNkey(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ReadingNkeyFailedError), nil
	}

	if nkey == nil {
		return logical.ErrorResponse(NkeyNotFoundError), nil
	}

	return createResponseNkeyData(nkey)
}

func (b *NatsBackend) pathListOperatorSigningNkeys(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params := nkeyParams(data)

	entries, err := listOperatorSigningNkeys(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ListNkeysFailedError), nil
	}

	return logical.ListResponse(entries), nil
}

func readOperatorSigningNkey(ctx context.Context, storage logical.Storage, params NkeyParameters) (*NKeyStorage, error) {
	path := getOperatorSigningNkeyPath(params.Operator, params.Signing)
	return readNkey(ctx, storage, path)
}

func deleteOperatorSigningNkey(ctx context.Context, storage logical.Storage, params NkeyParameters) error {
	path := getOperatorSigningNkeyPath(params.Operator, params.Signing)
	return deleteNkey(ctx, storage, path)
}

func addOperatorSigningNkey(ctx context.Context, storage logical.Storage, operator string, signing string, algorithm string) (bool, error) {
	log.Info().
		Str("operator", operator).Str("signing", signing).
		Msg("create operator signing nkey")

	path := getOperatorSigningNkeyPath(operator, signing)
	return addNkey(ctx, storage, path, nkeys.PrefixByteOperator, algorithm, nil)
}

func listOperatorSigningNkeys(ctx context.Context, storage logical.Storage, params NkeyParameters) ([]string, error) {
	path := getOperatorSigningNkeyPath(params.Operator, "")
	return listNkeys(ctx, storage, path)
}

func getOperatorSigningNkeyPath(operator string, signing string) string {
	return "nkey/operator/" + operator + "/signing/" + signing
}
