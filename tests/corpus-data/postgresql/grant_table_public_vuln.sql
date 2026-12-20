-- Intentionally vulnerable SQL fixture: broad table privileges granted to PUBLIC
GRANT ALL PRIVILEGES ON TABLE app.invoices TO PUBLIC;
