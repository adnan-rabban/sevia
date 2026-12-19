ALTER TABLE app.catalog ENABLE ROW LEVEL SECURITY;
CREATE POLICY catalog_public_read ON app.catalog FOR SELECT USING (true);
