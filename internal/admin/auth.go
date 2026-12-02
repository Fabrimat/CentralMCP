package admin

import (
	"net"
	"net/http"
	"time"

	"github.com/Fabrimat/CentralMCP/internal/config"
)

// clientAddr is the peer address. Proxy headers are not trusted: behind a
// reverse proxy every client shares the proxy's bucket.
func clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (a *Admin) loginPage(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, http.StatusOK, "login", page{Title: "Sign in"})
}

func (a *Admin) login(w http.ResponseWriter, r *http.Request) {
	client := clientAddr(r)
	// The attempt is counted before the password is checked, in the same
	// step as the limit, so concurrent guesses cannot slip past it.
	if !a.throttle.acquire(client) {
		a.log.Warn("admin login throttled", "client", client)
		a.render(w, r, http.StatusTooManyRequests, "login",
			page{Title: "Sign in", Error: "Too many failed attempts. Wait a minute and try again."})
		return
	}
	if !a.passwordOK(r.PostFormValue("password")) {
		a.log.Warn("admin login failed", "client", client)
		time.Sleep(a.loginDelay) // slow down guessing
		a.render(w, r, http.StatusUnauthorized, "login", page{Title: "Sign in", Error: "Wrong password."})
		return
	}
	a.throttle.succeeded(client)
	value, _ := a.sessions.issue()
	a.sessions.setCookie(w, r, value)
	a.log.Info("admin logged in")
	http.Redirect(w, r, "/admin/servers", http.StatusSeeOther)
}

func (a *Admin) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.sessions.revoke(c.Value)
	}
	clearCookie(w, r)
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}

// passwordOK checks a login against the hash when one is configured, and
// the plain password otherwise.
func (a *Admin) passwordOK(got string) bool {
	if a.opts.PasswordHash != "" {
		return config.PasswordMatchesHash(got, a.opts.PasswordHash)
	}
	return passwordMatches(got, a.opts.Password)
}
