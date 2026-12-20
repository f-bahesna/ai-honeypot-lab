package api

import (
	"embed"
	"io/fs"
	"net/http"
)

// The dashboard is 3 static files. It holds no data and no secret: the page
// asks for the admin token and calls the same JSON endpoints as `make agents`.
//
//go:embed dashboard/index.html dashboard/app.js dashboard/style.css
var dashboardFiles embed.FS

// dashboardCSP allows only this server's own script, style and API.
// No inline script, no third-party code, no framing: an attacker string that
// somehow reached the page as HTML still could not run.
const dashboardCSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
	"img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func dashboardHandler() http.Handler {
	sub, _ := fs.Sub(dashboardFiles, "dashboard") // cannot fail: the path is fixed and embedded
	files := http.StripPrefix("/dashboard/", http.FileServerFS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", dashboardCSP)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		files.ServeHTTP(w, r)
	})
}
