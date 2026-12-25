package grantexpiry

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/deprecation"
	"github.com/jfillman/clearance/internal/product"
)

// N-7: with a product domain the webhook reads the stamp under either prefix (an object stamped only under the domain
// at step 3 is decided, not refused as unstamped), excludes the domain's grants, and still refuses an unstamped object.
func TestTheWebhookReadsTheProductDomainStamp(t *testing.T) {
	m, _ := product.NewMigration("clearance.example", "3")
	h, err := NewHandler(Config{Mode: Enforce, ArgoCDUsers: []string{argo}, Now: func() time.Time { return now }, Product: m}, liveOnly, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	newOnly := cmDoc("app-cm", "")
	newOnly["metadata"].(map[string]any)["annotations"] = map[string]any{"clearance.example/rendered": h1}
	if r := post(t, h, reqFor(newOnly, nil)); !r.Allowed {
		t.Fatalf("a product-domain stamp at the listed hash: %+v", r)
	}
	if r := post(t, h, reqFor(cmDoc("app-cm", ""), nil)); r.Allowed {
		t.Fatal("an unstamped object was admitted")
	}
	wrong := cmDoc("app-cm", "")
	wrong["metadata"].(map[string]any)["annotations"] = map[string]any{"clearance.example/rendered": "deadbeef"}
	if r := post(t, h, reqFor(wrong, nil)); r.Allowed {
		t.Fatal("a product-domain stamp at an unlisted hash was admitted")
	}
	grantWrite := reqFor(cmDoc("g", ""), func(r map[string]any) {
		r["resource"] = map[string]any{"group": "clearance.example", "version": "v1", "resource": "clearancegrants"}
	})
	if r := post(t, h, grantWrite); !r.Allowed {
		t.Fatalf("the domain's grants are excluded as the legacy ones are: %+v", r)
	}
	// Without the domain the product-domain key is no stamp.
	if r := post(t, handler(t, Enforce, liveOnly), reqFor(newOnly, nil)); r.Allowed {
		t.Fatal("no domain: a clearance.example key was read as the stamp")
	}
}

// SEP-18: the webhook's name moves to grant-expiry.<domain> at step 3 (three segments for every domain), and its
// metrics carry the deprecated reads.
func TestTheWebhookNameAndTheDeprecatedReads(t *testing.T) {
	n, _ := product.New("clearance.example")
	if got := n.WebhookName(WebhookComponent); got != "grant-expiry.clearance.example" {
		t.Errorf("step 3 name %s", got)
	}
	if (product.Names{}).WebhookName(WebhookComponent) != WebhookName {
		t.Errorf("the legacy name is not %s", WebhookName)
	}
	deprecation.Use(deprecation.LegacyGateKeys)
	rec := httptest.NewRecorder()
	NewMetrics(nil, Enforce).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(rec.Body.String(), `clearance_deprecated_use_total{item="D-legacy-gate-keys"}`) {
		t.Errorf("metrics:\n%s", rec.Body.String())
	}
}
