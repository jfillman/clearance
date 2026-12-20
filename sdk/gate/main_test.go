package gate

import (
	"os"
	"testing"

	"github.com/jfillman/clearance/sdk/gate/internal/coretest"
)

func TestMain(m *testing.M) { os.Exit(coretest.Main(m)) }
