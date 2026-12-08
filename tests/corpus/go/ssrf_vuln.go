// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
package corpusvuln

import "net/http"

func proxyRemote(r *http.Request) (*http.Response, error) {
	return http.Get(r.URL.Query().Get("url"))
}
