// Syntactically similar safe counterpart fixture (MIT).
package corpussafe

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"database/sql"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os/exec"
)

type SafeCheckoutPayload struct {
	SKU      string
	Quantity int64
}

func hardenedTLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13}
}

func runExiftool(ctx context.Context, filePath string) *exec.Cmd {
	return exec.CommandContext(ctx, "exiftool", "--", filePath)
}

func lookupEmail(ctx context.Context, db *sql.DB, id string) *sql.Row {
	return db.QueryRowContext(ctx, "SELECT email FROM users WHERE id = $1", id)
}

func checkRegionHealth(client *http.Client, r *http.Request) (*http.Response, error) {
	return client.Get("https://api.example.com/health?region=" + url.QueryEscape(r.URL.Query().Get("region")))
}

func generateOTP() (string, error) {
	n, err := crand.Int(crand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func computeOrderTotal(lookupPrice func(string) int64, p SafeCheckoutPayload) int64 {
	return lookupPrice(p.SKU) * p.Quantity
}
