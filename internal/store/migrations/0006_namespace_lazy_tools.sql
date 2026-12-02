-- namespaces.lazy_tools: expose search_tools and call_tool instead of every
--                  tool of the namespace (default off).

ALTER TABLE namespaces ADD COLUMN lazy_tools INTEGER NOT NULL DEFAULT 0
    CHECK (lazy_tools IN (0, 1));
