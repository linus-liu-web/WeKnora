package service

import (
	"context"
	"errors"
	"testing"

	documentaclnative "github.com/Tencent/WeKnora/internal/documentacl/native"
	"github.com/stretchr/testify/require"
)

type fakeDocumentScopeResolver struct {
	ids   []string
	err   error
	calls int
	kb    string
}

func (f *fakeDocumentScopeResolver) Scope(_ context.Context, kb string) ([]string, error) {
	f.calls++
	f.kb = kb
	return f.ids, f.err
}

var _ documentaclnative.DocumentScopeResolver = (*fakeDocumentScopeResolver)(nil)

func TestResolveDocumentScope(t *testing.T) {
	ctx := context.Background()

	t.Run("nil resolver keeps legacy behaviour", func(t *testing.T) {
		scope, err := resolveDocumentScope(ctx, nil, "kb-1")
		require.NoError(t, err)
		require.False(t, scope.enforced)
		require.True(t, scope.allows("any-doc"))
	})

	t.Run("explicit allowlist filters restricted documents", func(t *testing.T) {
		resolver := &fakeDocumentScopeResolver{ids: []string{"doc-a", "doc-b"}}
		scope, err := resolveDocumentScope(ctx, resolver, "kb-1")
		require.NoError(t, err)
		require.True(t, scope.enforced)
		require.Equal(t, 1, resolver.calls)
		require.Equal(t, "kb-1", resolver.kb)
		require.True(t, scope.allows("doc-a"))
		require.True(t, scope.allows("doc-b"))
		require.False(t, scope.allows("doc-restricted"))
	})

	t.Run("empty allowlist hides every document", func(t *testing.T) {
		scope, err := resolveDocumentScope(ctx, &fakeDocumentScopeResolver{}, "kb-1")
		require.NoError(t, err)
		require.True(t, scope.enforced)
		require.False(t, scope.allows("doc-a"))
	})

	t.Run("scope error is enforced and returned so callers fail closed", func(t *testing.T) {
		resolver := &fakeDocumentScopeResolver{err: errors.New("acl unavailable")}
		scope, err := resolveDocumentScope(ctx, resolver, "kb-1")
		require.Error(t, err)
		require.True(t, scope.enforced)
		require.False(t, scope.allows("doc-a"))
	})
}
