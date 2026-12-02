-- Blocking tools by kind, from the annotations the upstream gives them.
--
-- block_kind:  '' blocks nothing by kind. 'destructive' hides every tool
--              that is not marked read-only and not marked non-destructive.
--              'write' hides every tool that is not marked read-only.
--              Tools without annotations count as neither.
-- kind_except: a JSON array of globs over upstream tool names that the
--              switch leaves alone (other denies still apply).

ALTER TABLE servers ADD COLUMN block_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN kind_except TEXT NOT NULL DEFAULT '';
