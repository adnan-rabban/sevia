CREATE OR REPLACE FUNCTION app.refresh_balance(uid uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  UPDATE app.wallets SET synced_at = now() WHERE user_id = uid;
END;
$$;
