package service

import (
	"context"

	documentaclnative "github.com/Tencent/WeKnora/internal/documentacl/native"
)

// documentScope is the caller-visible document allowlist for one knowledge base.
// enforced=false keeps pre-ACL behaviour for lite/internal callers where document
// ACL is not wired.
type documentScope struct {
	enforced bool
	allowed  map[string]struct{}
}

func (s documentScope) allows(id string) bool {
	if !s.enforced {
		return true
	}
	_, ok := s.allowed[id]
	return ok
}

// resolveDocumentScope asks the document ACL for the explicit allowlist of a KB.
// A nil resolver means document ACL is not wired (SQLite/lite or unit tests) and
// the caller keeps legacy behaviour. When a resolver is wired, an error is
// returned so security-sensitive callers can fail closed.
func resolveDocumentScope(
	ctx context.Context,
	resolver documentaclnative.DocumentScopeResolver,
	kbID string,
) (documentScope, error) {
	if resolver == nil {
		return documentScope{}, nil
	}
	ids, err := resolver.Scope(ctx, kbID)
	if err != nil {
		return documentScope{enforced: true}, err
	}
	allowed := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		allowed[id] = struct{}{}
	}
	return documentScope{enforced: true, allowed: allowed}, nil
}
