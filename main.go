// Command sshca signs OpenSSH user certificates with a CA key that stays at
// the provider holding it. The command line lives in cmd/sshca.
package main

import (
	"os"

	"github.com/meysam81/sshca/cmd/sshca"
)

// Set at release time: -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() { os.Exit(sshca.Main(version, commit, date)) }
