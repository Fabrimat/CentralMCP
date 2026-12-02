-- description: free text served to clients as the MCP server instructions
-- of the namespace (at most 4096 characters, checked by the store).

ALTER TABLE namespaces ADD COLUMN description TEXT NOT NULL DEFAULT '';
