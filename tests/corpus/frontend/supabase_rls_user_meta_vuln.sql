-- Unsafe RLS policy trusting user-modifiable user_metadata
CREATE POLICY admin_all ON public.invoices
  FOR ALL USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
