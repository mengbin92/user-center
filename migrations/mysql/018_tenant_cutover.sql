-- New tenants have no platform copy. Existing tenants get this marker only after verified purge.
ALTER TABLE tenant_schemas ADD COLUMN platform_retired_at DATETIME(3) NULL;
