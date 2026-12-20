-- Hardened SQL decoy: revoke PUBLIC write access and scope grants to explicit role
REVOKE ALL PRIVILEGES ON TABLE app.invoices FROM PUBLIC;
GRANT SELECT ON TABLE app.catalog TO PUBLIC;
GRANT ALL PRIVILEGES ON TABLE app.invoices TO app_migrator;
