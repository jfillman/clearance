package schemas

import (
	"strconv"

	"github.com/jfillman/clearance/internal/product"
)

// SchemaBase is the $id base of the schemas in SDK1Schemas (change-description, kind, policy, clearance-yaml and
// agent-definition): the product domain's (internal/product, N-7), compiled in. Until the owner sets the domain (Y-55)
// it is the legacy placeholder (product.LegacySchemaBase). The switch is internal/product's DefaultDomain, then
// `go test ./schemas -update` (it rewrites the $id of each) and `go generate ./internal/server` (the contract). The
// schemas published before SDK-1 keep their own $id.
var SchemaBase = product.Default().SchemaBase()

// SchemaID is the $id of a published schema.
func SchemaID(name string, version int) string {
	return SchemaBase + name + "/v" + strconv.Itoa(version) + ".json"
}
