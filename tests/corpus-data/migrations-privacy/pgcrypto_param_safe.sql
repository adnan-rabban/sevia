-- Hardened parameterized DEK reference without literal key in SQL
SELECT pgp_sym_encrypt($1, $2);
