// Command homelinkctl manages HomeLink device records and validates installation state.
package main

import (
	"context"
	"io"
	"os"

	"github.com/balyakin/homelink-gateway/internal/platform/bootstrap"
)

type cliRunner func(context.Context, []string, io.Writer, io.Writer) int

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, bootstrap.RunCLI)) }

func run(args []string, stdout, stderr io.Writer, execute cliRunner) int {
	if execute == nil {
		return 1
	}
	return execute(context.Background(), args, stdout, stderr)
}
