// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
package corpusvuln

import "crypto/tls"

func insecureTLSConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}
