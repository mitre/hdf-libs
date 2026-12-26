package push

import (
	"encoding/json"
	"fmt"
)

// Problem is one failure a push can know about before it writes anything.
type Problem struct {
	Kind   EntityKind
	Key    string
	Reason string
}

// Preflight lists every failure knowable without writing, which --no-partial
// turns into a refusal before the first write (ADR-0026 Decision 6): an entity
// withheld as a failure, a conflict that leaves the package's version unwritten,
// and a write the target's own validation refuses. validate may be nil.
func Preflight(plan Plan, validate func(Step) error) []Problem {
	var problems []Problem
	for _, w := range plan.Withheld {
		if w.Outcome == OutcomeFailed {
			problems = append(problems, Problem{Kind: w.Kind, Key: w.Key, Reason: w.Reason})
		}
	}
	for _, step := range plan.Steps {
		switch {
		case step.Action == ActionSkipConflicted:
			problems = append(problems, Problem{Kind: step.Entity.Kind, Key: step.Entity.Key,
				Reason: "a conflict layer kept the remote record: " + step.Reason})
		case step.Writes() && validate != nil:
			if err := validate(step); err != nil {
				problems = append(problems, Problem{Kind: step.Entity.Kind, Key: step.Entity.Key, Reason: err.Error()})
			}
		}
	}
	return problems
}

// ReadReceipt reads a prior receipt for conflict layer 3, refusing one written by
// another receipt format or for another target or system, whose recorded states
// describe records this push is not comparing against.
func ReadReceipt(data []byte, target, systemID string) (*Receipt, error) {
	var r Receipt
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("not a push receipt: %w", err)
	}
	switch {
	case r.Version != ReceiptVersion:
		return nil, fmt.Errorf("the receipt is format version %d; this build reads version %d", r.Version, ReceiptVersion)
	case r.Target != target:
		return nil, fmt.Errorf("the receipt is from a push to %q, not %q", r.Target, target)
	case r.SystemID != systemID:
		return nil, fmt.Errorf("the receipt is from a push to system %q, not %q", r.SystemID, systemID)
	}
	return &r, nil
}
