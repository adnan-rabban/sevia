-- Safe RLS policy trusting server-managed app_metadata
CREATE POLICY admin_all ON public.invoices
  FOR ALL USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
