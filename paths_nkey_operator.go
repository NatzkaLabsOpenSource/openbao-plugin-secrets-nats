package natsbackend

import (
	"context"

	"github.com/nats-io/nkeys"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/rs/zerolog/log"
)

func pathOperatorNkey(b *NatsBackend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "nkey/operator/" + framework.GenericNameRegex("operator") + "$",
			Fields: map[string]*framework.FieldSchema{
				"operator": {
					Type:        framework.TypeString,
					Description: "operator identifier",
					Required:    false,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.pathReadOperatorNkey,
				},
			},
			HelpSynopsis:    `Reads operator Nkeys.`,
			HelpDescription: `Operator Nkeys are created through issue/operator.`,
		},
		{
			Pattern: "nkey/operator/?$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.pathListOperatorNkeys,
				},
			},
			HelpSynopsis:    "pathRoleListHelpSynopsis",
			HelpDescription: "pathRoleListHelpDescription",
		},
	}
}

func (b *NatsBackend) pathReadOperatorNkey(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	params := nkeyParams(data)

	nkey, err := readOperatorNkey(ctx, req.Storage, params)
	if err != nil {
		return logical.ErrorResponse(ReadingNkeyFailedError), nil
	}

	if nkey == nil {
		return logical.ErrorResponse(NkeyNotFoundError), nil
	}

	return createResponseNkeyData(nkey)
}

func (b *NatsBackend) pathListOperatorNkeys(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	err := data.Validate()
	if err != nil {
		return logical.ErrorResponse(InvalidParametersError), logical.ErrInvalidRequest
	}

	entries, err := listOperatorNkeys(ctx, req.Storage)
	if err != nil {
		return logical.ErrorResponse(ListNkeysFailedError), nil
	}

	return logical.ListResponse(entries), nil
}

func readOperatorNkey(ctx context.Context, storage logical.Storage, params NkeyParameters) (*NKeyStorage, error) {
	path := getOperatorNkeyPath(params.Operator)
	return readNkey(ctx, storage, path)
}

func deleteOperatorNkey(ctx context.Context, storage logical.Storage, params NkeyParameters) error {
	path := getOperatorNkeyPath(params.Operator)
	return deleteNkey(ctx, storage, path)
}

func addOperatorNkey(ctx context.Context, storage logical.Storage, operator string, algorithm string, imported *NKeyStorage) (bool, error) {
	log.Info().
		Str("operator", operator).
		Msg("create operator nkey")

	return addNkey(ctx, storage, getOperatorNkeyPath(operator), nkeys.PrefixByteOperator, algorithm, imported)
}

func listOperatorNkeys(ctx context.Context, storage logical.Storage) ([]string, error) {
	path := getOperatorNkeyPath("")
	return listNkeys(ctx, storage, path)
}

func getOperatorNkeyPath(operator string) string {
	return "nkey/operator/" + operator
}
