// Held-out cases (Go), written after the rules were tuned.
package holdout

import (
	"math/rand"
	"net/http"
	"os/exec"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/mux"
)

func deleteItem(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	db.Exec("DELETE FROM items WHERE id = " + id) // VULN: sql
}

func deleteItemSafe(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	db.Exec("DELETE FROM items WHERE id = $1", id)
}

func run(c *gin.Context) {
	q := c.Query("q")
	exec.Command("sh", "-c", "grep "+q+" /var/log/app.log").Run() // VULN: cmd
}

func serve(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, "/srv/"+r.URL.Path) // VULN: path
}

func newToken() int {
	token := rand.Intn(1000000) // VULN: random
	return token
}
