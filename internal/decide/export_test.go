package decide

import (
	"context"

	"cel.dev/cel-go/common/types"
)

// FieldViolations is ctx.field_violations of a tool.call request, as the rules see it.
func (e *Engine) FieldViolations(req *EvaluationRequest) (int, error) {
	args, err := req.argsMap()
	if err != nil {
		return 0, err
	}
	act, _, _, err := e.get().buildContext(context.Background(), req, args)
	if err != nil {
		return 0, err
	}
	return int(act.vals[vFieldViolations].(types.Int)), nil
}
