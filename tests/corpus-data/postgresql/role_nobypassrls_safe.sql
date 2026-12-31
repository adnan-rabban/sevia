-- Safe: runtime role explicitly keeps NOBYPASSRLS so RLS policies always apply
ALTER ROLE app_runtime NOBYPASSRLS;
