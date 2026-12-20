package httpapi

import "net/http"

// registerRoutes 注册全部管理端 REST 路由。
func (s *Server) registerRoutes() {
	// 认证与会话
	s.addRoute(http.MethodGet, "/api/v1/auth/status", s.handleAuthStatus)
	s.addRoute(http.MethodPost, "/api/v1/auth/setup", s.handleAuthSetup)
	s.addRoute(http.MethodPost, "/api/v1/auth/login", s.handleAuthLogin)
	s.addRoute(http.MethodPost, "/api/v1/auth/logout", s.handleAuthLogout)
	s.addRoute(http.MethodGet, "/api/v1/auth/me", s.handleAuthMe)
	s.addRoute(http.MethodPut, "/api/v1/auth/password", s.handleChangePassword)

	// 服务资产
	s.addRoute(http.MethodGet, "/api/v1/services", s.handleListServices)
	s.addRoute(http.MethodPost, "/api/v1/services", s.handleCreateService)
	s.addRoute(http.MethodGet, "/api/v1/services/{id}", s.handleGetService)
	s.addRoute(http.MethodPut, "/api/v1/services/{id}", s.handleUpdateService)
	s.addRoute(http.MethodDelete, "/api/v1/services/{id}", s.handleDeleteService)

	// 端点
	s.addRoute(http.MethodPost, "/api/v1/services/{id}/endpoints", s.handleCreateEndpoint)
	s.addRoute(http.MethodPut, "/api/v1/endpoints/{id}", s.handleUpdateEndpoint)
	s.addRoute(http.MethodDelete, "/api/v1/endpoints/{id}", s.handleDeleteEndpoint)

	// 凭据
	s.addRoute(http.MethodPost, "/api/v1/services/{id}/credentials", s.handleCreateCredential)
	s.addRoute(http.MethodPut, "/api/v1/credentials/{id}", s.handleUpdateCredential)
	s.addRoute(http.MethodDelete, "/api/v1/credentials/{id}", s.handleDeleteCredential)
	s.addRoute(http.MethodPost, "/api/v1/credentials/{id}/reveal", s.handleRevealCredential)

	// MCP Token
	s.addRoute(http.MethodGet, "/api/v1/tokens", s.handleListTokens)
	s.addRoute(http.MethodPost, "/api/v1/tokens", s.handleCreateToken)
	s.addRoute(http.MethodPatch, "/api/v1/tokens/{id}", s.handleUpdateToken)
	s.addRoute(http.MethodDelete, "/api/v1/tokens/{id}", s.handleRevokeToken)

	// 审计
	s.addRoute(http.MethodGet, "/api/v1/audit", s.handleListAudit)

	// 设置与导入导出
	s.addRoute(http.MethodGet, "/api/v1/settings", s.handleGetSettings)
	s.addRoute(http.MethodPut, "/api/v1/settings", s.handleUpdateSettings)
	s.addRoute(http.MethodGet, "/api/v1/settings/export", s.handleExport)
	s.addRoute(http.MethodPost, "/api/v1/settings/import", s.handleImport)
}
