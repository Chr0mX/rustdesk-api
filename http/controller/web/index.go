package web

import (
	"encoding/json"
	"fmt"
	"github.com/gin-gonic/gin"
	"github.com/lejianwen/rustdesk-api/v2/global"
	"github.com/lejianwen/rustdesk-api/v2/http/middleware"
	apiResp "github.com/lejianwen/rustdesk-api/v2/http/response/api"
	"github.com/lejianwen/rustdesk-api/v2/service"
	"strconv"
	"strings"
)

type Index struct{}

// clearConfigScript wipes whatever ConfigJs previously set, for a visitor
// who's no longer authed (see ConfigJs). Mirrors every key the authed
// branch below sets - both the unprefixed and "wc-" prefixed forms.
const clearConfigScript = `localStorage.removeItem('api-server');
localStorage.removeItem('custom-rendezvous-server');
localStorage.removeItem('relay-server');
localStorage.removeItem('key');
localStorage.removeItem('access_token');
localStorage.removeItem('user_info');
const ws2_prefix = 'wc-';
localStorage.removeItem(ws2_prefix+'api-server');
localStorage.removeItem(ws2_prefix+'custom-rendezvous-server');
localStorage.removeItem(ws2_prefix+'relay-server');
localStorage.removeItem(ws2_prefix+'key');
localStorage.removeItem(ws2_prefix+'access_token');
localStorage.removeItem(ws2_prefix+'user_info');
`

// Index sends a visitor at "/" to wherever App.RootRedirect points -
// "/_admin/" by default (blank or "admin"), "/webclient/" if configured,
// or any other value verbatim (an absolute path or a full external URL) -
// see App.RootRedirect's own comment for why this isn't just a two-way
// choice.
func (i *Index) Index(c *gin.Context) {
	c.Redirect(302, rootRedirectTarget())
}

func rootRedirectTarget() string {
	switch strings.TrimSpace(global.Config.App.RootRedirect) {
	case "", "admin":
		return "/_admin/"
	case "webclient":
		return "/webclient/"
	default:
		return global.Config.App.RootRedirect
	}
}

// WebclientLogout is what the "Logout" link ConfigJs injects into the
// authenticated webclient page (see below) points at. The bundled webclient
// has no idea our custom wc_sess cookie exists, so nothing inside it could
// ever trigger a real sign-out - without this, the only way to actually
// deauthenticate was to log out of _admin instead. Also revokes the
// underlying access_token itself (service.UserService.Logout), not just
// the wc_sess cookie/cache entry, so replaying the same ?token=... in the
// URL bar afterward doesn't just quietly re-authenticate.
func (i *Index) WebclientLogout(c *gin.Context) {
	if token, ok := middleware.LookupWebclientSessionToken(c); ok && token != "" {
		user, _ := service.AllService.UserService.InfoByAccessToken(token)
		if user.Id != 0 {
			service.AllService.UserService.Logout(user, token)
		}
	}
	middleware.RevokeWebclientSession(c)
	c.Redirect(302, "/webclient/")
}

// ConfigJs seeds the values the webclient reads
// out of localStorage on load. It sets both the unprefixed keys (older
// flutter_hbb builds) and the "wc-" prefixed keys (the current build,
// which stores all of its settings under that prefix). Without
// custom-rendezvous-server/key set here, connection.ts falls back to
// its own hardcoded HOSTS list (rs-sg/rs-cn/rs-us.rustdesk.com).
//
// It only hands out the real id-server/relay-server/api-server/key to
// visitors middleware.WebclientAuth has already vetted (see router.go) -
// otherwise those values would be readable by anyone who can reach this
// URL, logged in or not, which is enough to abuse the rendezvous/relay
// server or impersonate it.
func (i *Index) ConfigJs(c *gin.Context) {
	// This has to be revalidated on every load: it reflects whatever the
	// admin most recently set (id-server/relay-server, or the webclient
	// override), and it's also the one place that decides whether *this*
	// visitor is authed right now. A cached response would keep serving
	// stale values/an old auth decision after either changes.
	c.Header("Cache-Control", "no-store, must-revalidate")

	authed, _ := c.Get(middleware.WebclientAuthedKey)
	if authed != true {
		// Actively wipe any id-server/relay-server/api-server/key this
		// visitor had from before, rather than just leaving them be. Without
		// this, logging out of _admin (middleware.RevokeWebclientSession)
		// would revoke the session server-side, but a webclient tab that
		// still had the old values cached in localStorage would keep
		// showing them until something else overwrote them - so
		// deauthenticating wouldn't visibly do anything on that side.
		c.Header("Content-Type", "application/javascript")
		c.String(200, clearConfigScript)
		return
	}

	apiServer := global.Config.Rustdesk.EffectiveWebclientApiServer()
	idServer := global.Config.Rustdesk.EffectiveWebclientIdServer()
	relayServer := global.Config.Rustdesk.EffectiveWebclientRelayServer()
	key := global.Config.Rustdesk.Key
	magicQueryonline := global.Config.Rustdesk.WebclientMagicQueryonline

	// The bundled webclient has its own, entirely separate "Account" login
	// under Settings, unrelated to wc_sess. Two different layers read the
	// login state from two DIFFERENT localStorage namespaces:
	//   - the Dart/Rust core (main.dart.js) reads plain, unprefixed keys
	//     "access_token"/"user_info" (see hm()/bLJ() in main.dart.js) -
	//     this is what actually authorizes API calls like /api/currentUser.
	//   - the JS web-shell that renders the Settings UI (js/dist/index.js)
	//     reads its OWN "wc-" prefixed copies via a separate storage
	//     wrapper (class k, prefix "wc-" - see its "wc-access_token"/
	//     "wc-user_info" usage), same convention already used below for
	//     api-server/relay-server/key. Setting only the unprefixed pair
	//     satisfies the core (API calls succeed) but leaves the Account
	//     *page* itself still showing a login prompt, since it never reads
	//     the unprefixed keys at all.
	// Both must be set for a visitor who already authenticated through our
	// outer login page to avoid a second, unrelated login prompt inside
	// Settings -> Account.
	accessTokenScript := "localStorage.removeItem('access_token');\nlocalStorage.removeItem('user_info');\nlocalStorage.removeItem('wc-access_token');\nlocalStorage.removeItem('wc-user_info');"
	if sessionToken, hasSession := middleware.LookupWebclientSessionToken(c); hasSession && sessionToken != "" {
		if user, _ := service.AllService.UserService.InfoByAccessToken(sessionToken); user.Id != 0 {
			if userInfoJson, err := json.Marshal((&apiResp.UserPayload{}).FromUser(user)); err == nil {
				quotedToken := strconv.Quote(sessionToken)
				quotedUserInfo := strconv.Quote(string(userInfoJson))
				accessTokenScript = fmt.Sprintf(
					"localStorage.setItem('access_token', %v);\nlocalStorage.setItem('user_info', %v);\nlocalStorage.setItem('wc-access_token', %v);\nlocalStorage.setItem('wc-user_info', %v);",
					quotedToken, quotedUserInfo, quotedToken, quotedUserInfo)
			}
		}
	}

	tmp := fmt.Sprintf(`localStorage.setItem('api-server', %v);
localStorage.setItem('custom-rendezvous-server', %v);
localStorage.setItem('relay-server', %v);
localStorage.setItem('key', %v);
%s
const ws2_prefix = 'wc-';
localStorage.setItem(ws2_prefix+'api-server', %v);
localStorage.setItem(ws2_prefix+'custom-rendezvous-server', %v);
localStorage.setItem(ws2_prefix+'relay-server', %v);
localStorage.setItem(ws2_prefix+'key', %v);

window.webclient_magic_queryonline = %d;
window.ws_host = %v;

// The bundled webclient has no concept of our custom session cookie, so
// nothing inside it can trigger a real sign-out - inject a visible button
// that does, since otherwise the only way to deauthenticate was via
// _admin. POSTs rather than navigating a plain <a href> so a cross-site
// link/image can't trigger it (see /webclient-logout's POST-only route).
(function () {
  var a = document.createElement('a');
  a.href = '#';
  a.textContent = 'Logout';
  a.style.cssText = 'position:fixed;bottom:8px;right:8px;z-index:2147483647;background:#1677ff;color:#fff;padding:4px 10px;border-radius:4px;font:12px system-ui,sans-serif;text-decoration:none;opacity:.85;cursor:pointer;';
  a.addEventListener('click', function (e) {
    e.preventDefault();
    fetch('/webclient-logout', {method: 'POST'}).catch(function () {}).then(function () {
      window.location.href = '/webclient/';
    });
  });
  document.addEventListener('DOMContentLoaded', function () {
    document.body.appendChild(a);
  });
})();
`, strconv.Quote(apiServer), strconv.Quote(idServer), strconv.Quote(relayServer), strconv.Quote(key),
		accessTokenScript,
		strconv.Quote(apiServer), strconv.Quote(idServer), strconv.Quote(relayServer), strconv.Quote(key),
		magicQueryonline, strconv.Quote(global.Config.Rustdesk.WsHost))

	c.Header("Content-Type", "application/javascript")
	c.String(200, tmp)
}
