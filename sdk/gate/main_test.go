package gate

import (
	"os"
	"testing"

	"clearancehq.dev/clearance/sdk/gate/internal/coretest"
)

func TestMain(m *testing.M) { os.Exit(coretest.Main(m)) }
