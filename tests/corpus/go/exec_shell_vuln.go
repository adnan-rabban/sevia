// Intentionally vulnerable evaluation fixture (MIT). Never deploy.
package corpusvuln

import "os/exec"

func runShellCommand(userCmd string) *exec.Cmd {
	return exec.Command("sh", "-c", userCmd)
}
