-- Access rules scoped to one namespace (a key profile).
--
-- namespace_id: NULL applies the rule in every namespace; otherwise only
--               to calls made through that namespace. No ON DELETE CASCADE:
--               deleting a namespace removes its rules explicitly.

ALTER TABLE access_rules ADD COLUMN namespace_id INTEGER REFERENCES namespaces (id);
