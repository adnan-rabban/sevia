-- Vulnerable: runtime role granted BYPASSRLS disables row-level tenant isolation
ALTER ROLE app_runtime BYPASSRLS;
