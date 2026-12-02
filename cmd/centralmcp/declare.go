package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Fabrimat/CentralMCP/internal/config"
	"github.com/Fabrimat/CentralMCP/internal/declare"
	"github.com/Fabrimat/CentralMCP/internal/store"
)

// exportConfig runs "centralmcp export [-o FILE] [-plain-urls]". It uses the
// same environment as the server (data dir and secret key) and changes no
// configuration. It refuses a data dir without a database, so a wrong path
// is an error rather than an empty export.
func exportConfig(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("o", "", "write the file here instead of to standard output")
	plain := fs.Bool("plain-urls", false, "write server URLs in the clear (a URL with a query or fragment is still a reference)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: centralmcp export [-o FILE] [-plain-urls]")
		fmt.Fprintln(fs.Output(), "Writes servers and namespaces as JSON. Secrets and, by default, URLs are written as the names of")
		fmt.Fprintln(fs.Output(), "environment variables, listed on standard error; their values are never written.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return errors.New("export takes no arguments")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := requireDatabase(cfg.DataDir); err != nil {
		return err
	}
	ctx := context.Background()
	db, err := store.Open(ctx, cfg.DataDir, cfg.SecretKey)
	if err != nil {
		return err
	}
	defer db.Close()
	f, vars, err := declare.Export(ctx, db, declare.ExportOptions{PlainURLs: *plain})
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := declare.Write(&buf, f); err != nil {
		return err
	}
	if *out == "" {
		_, err = stdout.Write(buf.Bytes())
	} else {
		err = os.WriteFile(*out, buf.Bytes(), 0o600)
	}
	if err != nil {
		return err
	}
	if len(vars) > 0 {
		fmt.Fprintln(stderr, "The file refers to these environment variables (set them before an apply that creates or changes the server):")
		for _, v := range vars {
			fmt.Fprintf(stderr, "  %s: %s\n", v.Name, v.What)
		}
	}
	return nil
}

// applyConfig runs "centralmcp apply [-dry-run] [-prune] FILE". It writes
// through the same rules as the admin UI. Restart the gateway afterwards so
// it loads the new configuration, as after import-metamcp.
func applyConfig(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "check the file and print the plan without writing anything")
	prune := fs.Bool("prune", false, "delete servers and namespaces that are not in the file, with their OAuth grants and API keys")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: centralmcp apply [-dry-run] [-prune] FILE")
		fmt.Fprintln(fs.Output(), "Makes the stored configuration match FILE (see centralmcp export); - reads standard input.")
		fmt.Fprintln(fs.Output(), "Nothing is written unless the whole file is valid.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("expected one configuration file")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	in := stdin
	if name := fs.Arg(0); name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	file, err := declare.Parse(in)
	if err != nil {
		return err
	}
	// A dry run must not create a database at a wrong path.
	if *dryRun {
		if err := requireDatabase(cfg.DataDir); err != nil {
			return err
		}
	}
	ctx := context.Background()
	db, err := store.Open(ctx, cfg.DataDir, cfg.SecretKey)
	if err != nil {
		return err
	}
	defer db.Close()
	rep, err := declare.Apply(ctx, db, file, declare.ApplyOptions{DryRun: *dryRun, Prune: *prune, Getenv: getenv})
	if rep != nil {
		for _, l := range rep.Lines {
			fmt.Fprintln(stdout, l)
		}
	}
	if err != nil {
		return err
	}
	switch {
	case *dryRun:
		fmt.Fprintf(stdout, "Dry run: %d change(s) planned, nothing was written.\n", rep.Changes)
	case rep.Changes == 0:
		fmt.Fprintln(stdout, "Nothing to change.")
	default:
		fmt.Fprintf(stdout, "%d change(s) written. Restart the gateway so it loads them.\n", rep.Changes)
	}
	return nil
}

// requireDatabase refuses a data dir that holds no database.
func requireDatabase(dataDir string) error {
	path := filepath.Join(dataDir, store.FileName)
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("no database at %s: check CENTRALMCP_DATA_DIR", path)
	}
	return nil
}
