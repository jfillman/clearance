package trust

import (
	"encoding/json"

	"github.com/jfillman/clearance/client"
)

// ServedJSON is a key set that the client read (client.Keys), as JSON for token.ReadJWKS. client.JWK cannot say that a member
// was absent and marshals it as empty, and an empty alg or use is another kind of key: so what is empty is left out here. The
// client keeps an alg that the core did send as "" apart from none.
func ServedJSON(set *client.JWKS) ([]byte, error) {
	keys := make([]map[string]string, 0, len(set.Keys))
	for _, k := range set.Keys {
		m := map[string]string{}
		for name, v := range map[string]string{"kty": k.Kty, "crv": k.Crv, "x": k.X, "y": k.Y, "kid": k.Kid, "alg": k.Alg, "use": k.Use} {
			if v != "" {
				m[name] = v
			}
		}
		keys = append(keys, m)
	}
	return json.Marshal(map[string]any{"keys": keys})
}
