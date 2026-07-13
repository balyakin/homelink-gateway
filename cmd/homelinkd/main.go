// Command homelinkd runs the HomeLink WebRTC-to-TUN gateway daemon.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/balyakin/homelink-gateway/internal/platform/bootstrap"
)

type daemonRunner func(context.Context, string) error

func main() { os.Exit(run(os.Args[1:], os.Stderr, bootstrap.RunDaemon)) }

func run(args []string, stderr io.Writer, start daemonRunner) int {
	if stderr == nil || start == nil {
		return 1
	}
	set := flag.NewFlagSet("homelinkd", flag.ContinueOnError)
	set.SetOutput(io.Discard)
	configPath := set.String("config", "", "configuration path")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *configPath == "" {
		writeError(stderr, "usage invalid")
		return 2
	}
	err := start(context.Background(), *configPath)
	if err == nil {
		return 0
	}
	if errors.Is(err, bootstrap.ErrDaemonConfiguration) {
		writeError(stderr, "configuration invalid")
		return 2
	}
	if errors.Is(err, bootstrap.ErrDaemonInstallation) {
		writeError(stderr, "installation incomplete")
		return 3
	}
	writeError(stderr, "runtime failure")
	return 1
}

func writeError(stderr io.Writer, message string) { _, _ = fmt.Fprintln(stderr, "homelinkd:", message) }
