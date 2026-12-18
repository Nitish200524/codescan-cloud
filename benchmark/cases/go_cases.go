// Benchmark corpus (Go). A line ending in a VULN marker comment must be reported with that rule on that line.
package bench

import (
	"crypto/md5"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

func sqlSprintf(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)
	db.Query(q) // VULN: sql
}

func sqlParam(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	db.Query("SELECT * FROM users WHERE name = $1", name)
}

func cmdShell(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	exec.Command("sh", "-c", "ping -c 1 "+host).Run() // VULN: cmd
}

func cmdFixed(w http.ResponseWriter, r *http.Request) {
	exec.Command("uptime").Run()
}

func pathRead(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("f")
	data, _ := os.ReadFile("/srv/files/" + name) // VULN: path
	w.Write(data)
}

func pathSafe(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("f"))
	data, _ := os.ReadFile("/srv/files/" + name)
	w.Write(data)
}

func ssrf(w http.ResponseWriter, r *http.Request) {
	resp, _ := http.Get(r.URL.Query().Get("url")) // VULN: ssrf
	_ = resp
}

func redirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Query().Get("next"), 302) // VULN: redirect
}

func hash(b []byte) []byte {
	h := md5.New() // VULN: hash
	h.Write(b)
	return h.Sum(nil)
}

var insecure = &tls.Config{InsecureSkipVerify: true} // VULN: tls

var apiPassword = "prod-db-password-123" // VULN: secret

func timing(token, supplied string) bool {
	return supplied == token // VULN: timing
}
