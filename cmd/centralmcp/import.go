package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/Fabrimat/CentralMCP/internal/config"
	"github.com/Fabrimat/CentralMCP/internal/metamcp"
	"github.com/Fabrimat/CentralMCP/internal/store"
)

// importMetaMCP runs "centralmcp import-metamcp [-dry-run] FILE". It uses the
// same environment as the server (data dir and secret key). Restart the
// gateway afterwards so it picks the new configuration up.
func importMetaMCP(args []string) error {
	fs := flag.NewFlagSet("import-metamcp", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "show what would be imported without writing anything")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: centralmcp import-metamcp [-dry-run] FILE")
		fmt.Fprintln(fs.Output(), "FILE is a MetaMCP export; see docs/metamcp-import.md.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("expected one export file")
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()
	export, err := metamcp.Parse(f)
	if err != nil {
		return err
	}

	ctx := context.Background()
	db, err := store.Open(ctx, cfg.DataDir, cfg.SecretKey)
	if err != nil {
		return err
	}
	defer db.Close()

	rep, err := metamcp.Import(ctx, db, export, *dryRun)
	if err != nil {
		return err
	}
	if *dryRun {
		fmt.Println("Dry run: nothing was written.")
	}
	for _, line := range rep.Lines {
		fmt.Println(line)
	}
	if len(rep.OAuth) > 0 {
		fmt.Printf("\n%d OAuth servers were imported without tokens; connect them in the admin UI.\n", len(rep.OAuth))
	}
	if !*dryRun {
		fmt.Println("\nRestart CentralMCP to apply the imported configuration.")
	}
	return nil
}
