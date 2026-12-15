package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Tencent/WeKnora/internal/application/service"
	"github.com/Tencent/WeKnora/internal/middleware"
	"github.com/Tencent/WeKnora/internal/types"
	"github.com/Tencent/WeKnora/internal/types/interfaces"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type policyAgentService struct {
	interfaces.CustomAgentService
	agent  *types.CustomAgent
	err    error
	set    *types.AgentUseAccess
	setErr error
}

func (s *policyAgentService) GetAgentByID(context.Context, string) (*types.CustomAgent, error) {
	return s.agent, s.err
}

func (s *policyAgentService) SetAgentUseAccess(
	_ context.Context, _ string, policy *types.AgentUseAccess,
) error {
	s.set = policy
	return s.setErr
}

func policyRequestContext(caller types.Caller, scope *types.TenantAPIKeyScope) context.Context {
	ctx := types.WithCaller(context.Background(), caller)
	if scope != nil {
		ctx = types.WithTenantAPIKeyScope(ctx, *scope)
	}
	return ctx
}

func TestAgentUseAccessPolicyListRequiresAdminWithoutRBACMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(middleware.ErrorHandler())
	r.GET("/agents/:id/use-access", (&CustomAgentHandler{}).GetAgentUseAccess)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/agents/agent/use-access", nil))
	require.Equal(t, http.StatusForbidden, w.Code)
}

func TestPolicyEndpointRejectsCompatibilityAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(middleware.ErrorHandler())
	r.Handle(http.MethodGet, "/agents/agent/use-access", (&CustomAgentHandler{}).GetAgentUseAccess)
	ctx := types.WithCaller(context.Background(), types.Caller{TenantID: 7, Role: types.TenantRoleAdmin})
	ctx = context.WithValue(ctx, types.TenantRoleTrustedContextKey, false)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/agents/agent/use-access", nil).WithContext(ctx))
	require.Equal(t, http.StatusForbidden, w.Code)
}

func TestAgentUseAccessPolicyListAllowsAdminAndFullAccessKeyOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restricted := &types.AgentUseAccess{Mode: "restricted", UserIDs: []string{"11111111-1111-4111-8111-111111111111"}}
	for _, tc := range []struct {
		name   string
		caller types.Caller
		scope  *types.TenantAPIKeyScope
		want   int
	}{
		{name: "verified admin", caller: types.Caller{TenantID: 7, Role: types.TenantRoleAdmin}, want: http.StatusOK},
		{name: "full access key", scope: &types.TenantAPIKeyScope{FullAccess: true}, want: http.StatusOK},
		{name: "scoped key", scope: &types.TenantAPIKeyScope{FullAccess: false}, want: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &policyAgentService{agent: &types.CustomAgent{
				ID: "restricted", TenantID: 7, UseAccess: restricted,
			}}
			r := gin.New()
			r.Use(middleware.ErrorHandler())
			r.GET("/agents/:id/use-access", (&CustomAgentHandler{service: svc}).GetAgentUseAccess)
			req := httptest.NewRequest(http.MethodGet, "/agents/restricted/use-access", nil)
			req = req.WithContext(policyRequestContext(tc.caller, tc.scope))
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			require.Equal(t, tc.want, w.Code, w.Body.String())
			if tc.want == http.StatusOK {
				require.JSONEq(t,
					`{"success":true,"data":{"mode":"restricted","user_ids":["11111111-1111-4111-8111-111111111111"]}}`,
					w.Body.String())
				require.Equal(t, "private, no-store", w.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestAgentUseAccessPolicySetPassesPolicyToService(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &policyAgentService{}
	r := gin.New()
	r.Use(middleware.ErrorHandler())
	r.PUT("/agents/:id/use-access", (&CustomAgentHandler{service: svc}).SetAgentUseAccess)
	body := `{"mode":"restricted","user_ids":["11111111-1111-4111-8111-111111111111"]}`
	req := httptest.NewRequest(http.MethodPut, "/agents/restricted/use-access", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(policyRequestContext(types.Caller{TenantID: 7}, &types.TenantAPIKeyScope{FullAccess: true}))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotNil(t, svc.set)
	require.Equal(t, "restricted", svc.set.Mode)
	require.Equal(t, []string{"11111111-1111-4111-8111-111111111111"}, svc.set.UserIDs)
}

func TestGetAgentHidesUsageDeniedAgentAsNotFound(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(middleware.ErrorHandler())
	h := &CustomAgentHandler{service: &policyAgentService{err: service.ErrAgentUseDenied}}
	r.GET("/agents/:id", h.GetAgent)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/agents/restricted", nil)
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}
