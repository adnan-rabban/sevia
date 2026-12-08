// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
package corpusvuln

import (
	"database/sql"
	"fmt"
)

func lookupEmail(db *sql.DB, id string) *sql.Row {
	return db.QueryRow(fmt.Sprintf("SELECT email FROM users WHERE id = '%s'", id))
}
