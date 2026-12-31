package trust

import (
	"encoding/json"

	"github.com/jfillman/clearance/client"
)

// ServedJSON is a key set that the client read (client.Keys), as JSON for token.ReadJWKS. An empty member of a client.JWK was
// not sent, and is left out here: written as "" it would make a key of ours another kind. An alg or use that the core did send
// as "" or null is not empty in a client.JWK, which then holds its JSON (the two characters "", or null), so it stays another
// kind, as it is for a reader of the bytes.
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
