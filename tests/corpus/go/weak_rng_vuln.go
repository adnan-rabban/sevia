// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
package corpusvuln

import (
	"fmt"
	"math/rand"
)

func generateOTP() string {
	return fmt.Sprintf("%06d", rand.Intn(1000000))
}
