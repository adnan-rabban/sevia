ALTER TABLE app.invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY invoices_all ON app.invoices FOR ALL USING (true);
