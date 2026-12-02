package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"time"
)

const usageText = `usage: centralmcp [command]

Without a command, centralmcp runs the gateway.

Commands:
  health          print the health of the running gateway (reads the control socket)
  healthcheck     exit 0 when the gateway answers /healthz (container health check)
  export          write the configuration as JSON
  apply           apply a configuration file
  import-metamcp  import servers and namespaces from a MetaMCP export
  hash-password   read a password on standard input and print its bcrypt hash
  version         print the version
  help            print this help

Run "centralmcp <command> -h" for the options of export, apply, health and import-metamcp.
Configuration is read from CENTRALMCP_* environment variables; see the README.
`

// dispatch runs the subcommand named by args (os.Args without the program
// name). serve is true only when there is no argument: then the caller starts
// the gateway. Anything else, including help flags and unknown commands or
// flags, is handled here and never opens the database or a listener.
func dispatch(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) (code int, serve bool) {
	if len(args) == 0 {
		return 0, true
	}
	switch args[0] {
	case "healthcheck":
		return healthcheck(), false
	case "health":
		return runHealth(args[1:], stdout, stderr, getenv, time.Now()), false
	case "export", "apply":
		var err error
		if args[0] == "export" {
			err = exportConfig(args[1:], stdout, stderr)
		} else {
			err = applyConfig(args[1:], stdin, stdout, stderr, getenv)
		}
		return cmdExit(err, stderr), false
	case "hash-password":
		// It takes no arguments: the password comes on standard input only.
		if len(args) > 1 {
			if isHelp(args[1]) {
				fmt.Fprintln(stdout, "usage: centralmcp hash-password < file-with-the-password")
				return 0, false
			}
			fmt.Fprintln(stderr, "hash-password takes no arguments; it reads the password from standard input")
			return 2, false
		}
		return cmdExit(hashPassword(stdin, stdout), stderr), false
	case "import-metamcp":
		err := importMetaMCP(args[1:])
		if err != nil && !errors.Is(err, flag.ErrHelp) {
			slog.Error("import failed", "err", err)
			return 1, false
		}
		return 0, false
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "centralmcp", version)
		return 0, false
	}
	if isHelp(args[0]) {
		fmt.Fprint(stdout, usageText)
		return 0, false
	}
	fmt.Fprintf(stderr, "centralmcp: unknown command or flag %q\n\n%s", args[0], usageText)
	return 2, false
}

func isHelp(arg string) bool {
	switch arg {
	case "help", "-h", "-help", "--help":
		return true
	}
	return false
}

// cmdExit prints err and maps it to an exit code; a help request made with
// -h is a success, since the flag set already printed its usage.
func cmdExit(err error, stderr io.Writer) int {
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	default:
		fmt.Fprintln(stderr, err)
		return 1
	}
}
