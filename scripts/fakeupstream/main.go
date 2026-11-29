// Command fakeupstream serves several fake MCP servers for the memory check:
// /s1/mcp ... /sN/mcp, each with a number of tools that echo their input.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type echoIn struct {
	Text  string `json:"text" jsonschema:"text to echo back"`
	Times int    `json:"times,omitempty" jsonschema:"how many times to repeat it"`
}

func main() {
	addr := flag.String("addr", ":9000", "listen address")
	servers := flag.Int("servers", 15, "number of MCP servers")
	tools := flag.Int("tools", 20, "tools per server")
	flag.Parse()

	mux := http.NewServeMux()
	for i := 1; i <= *servers; i++ {
		s := mcp.NewServer(&mcp.Implementation{Name: fmt.Sprintf("fake-%d", i), Version: "1"}, nil)
		for j := 1; j <= *tools; j++ {
			mcp.AddTool(s, &mcp.Tool{
				Name:        fmt.Sprintf("tool_%d", j),
				Description: fmt.Sprintf("Tool %d of fake server %d. Echoes its input, optionally repeated; a description of typical length for a real tool.", j, i),
			}, func(_ context.Context, _ *mcp.CallToolRequest, in echoIn) (*mcp.CallToolResult, any, error) {
				n := max(in.Times, 1)
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strings.Repeat(in.Text, n)}}}, nil, nil
			})
		}
		h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
		mux.Handle(fmt.Sprintf("/s%d/mcp", i), h)
	}
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("serving %d fake MCP servers with %d tools each on %s", *servers, *tools, *addr)
	log.Fatal(srv.ListenAndServe())
}
