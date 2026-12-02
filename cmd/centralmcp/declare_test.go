package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

func TestExportThenApplyElsewhere(t *testing.T) {
	key := make([]byte, 32)
	t.Setenv("CENTRALMCP_SECRET_KEY", base64.StdEncoding.EncodeToString(key))
	t.Setenv("CENTRALMCP_ADMIN_PASSWORD", "pw")
	src, dst := t.TempDir(), t.TempDir()

	t.Setenv("CENTRALMCP_DATA_DIR", src)
	st, err := store.Open(context.Background(), src, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateServer(context.Background(), &store.Server{Name: "gh", URL: "https://gh.example.test/mcp",
		Transport: store.TransportStreamableHTTP, AuthMode: store.AuthStatic, StaticBearer: "BEARER-MARK-99", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st.Close()

	file := filepath.Join(t.TempDir(), "centralmcp.json")
	var out, errOut bytes.Buffer
	if err := exportConfig([]string{"-o", file}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(file)
	if strings.Contains(string(b), "BEARER-MARK-99") || !strings.Contains(errOut.String(), "CENTRALMCP_SERVER_GH_BEARER") {
		t.Fatalf("file:\n%s\nstderr:\n%s", b, errOut.String())
	}

	t.Setenv("CENTRALMCP_DATA_DIR", dst)
	values := map[string]string{"CENTRALMCP_SERVER_GH_URL": "https://gh.example.test/mcp", "CENTRALMCP_SERVER_GH_BEARER": "BEARER-MARK-99"}
	getenv := func(k string) string { return values[k] }
	out.Reset()
	// No database yet: a dry run refuses instead of creating one.
	if err := applyConfig([]string{"-dry-run", file}, nil, &out, &errOut, getenv); err == nil || !strings.Contains(err.Error(), "no database") {
		t.Fatalf("dry run without a database: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, store.FileName)); err == nil {
		t.Fatal("the dry run created a database")
	}
	out.Reset()
	if err := applyConfig([]string{file}, nil, &out, &errOut, getenv); err != nil || !strings.Contains(out.String(), "1 change(s) written") {
		t.Fatalf("apply: %v\n%s", err, out.String())
	}
	// From standard input, as a dry run and then for real: nothing left to do.
	out.Reset()
	if err := applyConfig([]string{"-dry-run", "-"}, bytes.NewReader(b), &out, &errOut, getenv); err != nil || !strings.Contains(out.String(), "Dry run: 0 change(s) planned") {
		t.Fatalf("dry run from stdin: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := applyConfig([]string{"-"}, bytes.NewReader(b), &out, &errOut, getenv); err != nil || !strings.Contains(out.String(), "Nothing to change.") {
		t.Fatalf("second apply: %v\n%s", err, out.String())
	}

	// Export refuses a data dir without a database.
	t.Setenv("CENTRALMCP_DATA_DIR", t.TempDir())
	if err := exportConfig(nil, &out, &errOut); err == nil || !strings.Contains(err.Error(), "no database") {
		t.Fatalf("export without a database: %v", err)
	}
	if strings.Contains(out.String()+errOut.String(), "BEARER-MARK-99") {
		t.Fatal("a secret was printed")
	}
}
