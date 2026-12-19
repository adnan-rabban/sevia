-- Vulnerable hardcoded literal key passed to pgcrypto
SELECT pgp_sym_encrypt(nik, 'HardcodedProdSecret2026');
