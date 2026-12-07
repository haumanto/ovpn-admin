package main

// registerPanelRoutes registers every route of the panel on mux and returns the patterns it registered, in order.
// It is main()'s list moved here without a change of any route or handler, so that a test can enumerate the routes
// the panel really has (TestNoRemoteResetExists): a route that is not in that list is not registered, and one that
// is added shows up there and has to be looked at.
//
// The routes the session chain answers itself (login, logout, enrollment) are not here; they are sessionAuth.Routes().

import (
	"fmt"
	"net/http"
	"strings"
)

func registerPanelRoutes(mux *http.ServeMux, a *OvpnAdmin, base string, static http.Handler, metricsPath string, metrics http.Handler) []string {
	var patterns []string
	handle := func(pattern string, h http.Handler) {
		mux.Handle(pattern, h)
		patterns = append(patterns, pattern)
	}
	handleFunc := func(pattern string, f func(http.ResponseWriter, *http.Request)) {
		handle(pattern, http.HandlerFunc(f))
	}

	handle(base, http.StripPrefix(strings.TrimRight(base, "/"), static))
	handleFunc(base+"api/server/settings", a.serverSettingsHandler)
	handleFunc(base+"api/address-plan", a.addressPlanHandler)
	handleFunc(base+"api/users/list", a.userListHandler)
	handleFunc(base+"api/user/create", a.userCreateHandler)
	handleFunc(base+"api/user/change-password", a.userChangePasswordHandler)
	handleFunc(base+"api/user/rotate", a.userRotateHandler)
	handleFunc(base+"api/user/delete", a.userDeleteHandler)
	handleFunc(base+"api/user/revoke", a.userRevokeHandler)
	handleFunc(base+"api/user/unrevoke", a.userUnrevokeHandler)
	handleFunc(base+"api/user/config/show", a.userShowConfigHandler)
	handleFunc(base+"api/user/disconnect", a.userDisconnectHandler)
	handleFunc(base+"api/user/statistic", a.userStatisticHandler)
	handleFunc(base+"api/user/audit", a.userAuditHandler)
	handleFunc(base+"api/bans", a.bansHandler)
	handleFunc(base+"api/ban/manual", a.banManualHandler)
	handleFunc(base+"api/unban", a.unbanHandler)
	handleFunc(base+"api/user/ccd", a.userShowCcdHandler)
	handleFunc(base+"api/user/ccd/apply", a.userApplyCcdHandler)
	handleFunc(base+"api/audit/admin", a.adminAuditListHandler)
	handleFunc(base+"api/audit/verify", a.adminAuditVerifyHandler)
	handleFunc(base+"api/alerts", a.alertsViewHandler)
	handleFunc(base+"api/alerts/signal", a.alertsSignalHandler)
	handleFunc(base+"api/alerts/baseline", a.alertsBaselineHandler)
	handleFunc(base+"api/alerts/downloads", a.alertsDownloadsHandler)
	handleFunc(base+"api/certs/expiry", a.certsExpiryHandler)
	handleFunc(base+"api/user/renew", a.userRenewHandler)
	handleFunc(base+"api/server/renew", a.serverRenewHandler)
	handleFunc(base+"api/server/confirm-renew", a.serverConfirmRenewHandler)
	handleFunc(base+"api/selftest", a.selfTestHandler)
	handleFunc(base+"api/hash-cost", a.hashCostHandler)
	handleFunc(base+"api/audit-append", a.auditAppendHandler)

	handleFunc(base+"api/sync/last/try", a.lastSyncTimeHandler)
	handleFunc(base+"api/sync/last/successful", a.lastSuccessfulSyncTimeHandler)
	handleFunc(base+"api/sync/last/applied", a.lastAppliedSyncTimeHandler)
	handleFunc(base+downloadCertsApiUrl, a.downloadCertsHandler)
	handleFunc(base+downloadCcdApiUrl, a.downloadCcdHandler)

	handle(metricsPath, metrics)
	handleFunc(base+"ping", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "pong")
	})
	return patterns
}
