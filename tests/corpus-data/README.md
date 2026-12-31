# `sevia-data-security` 5-Stack Evaluation Corpus

Isolated, 1:1 balanced (`32` vulnerable / `32` hardened decoys = `64` cases) evaluation corpus for `skills/sevia-data-security/scripts/data-guard.cjs` covering:

- `postgresql/` (`8/8` — `DAT-01`, `DAT-02`, `DAT-03`, `DAT-04`, `DAT-09`)
- `mysql-mssql/` (`4/4` — `DAT-01`, `DAT-09`)
- `redis-valkey/` (`5/5` — `DAT-05`, `DAT-07`)
- `mongodb-search/` (`5/5` — `DAT-06`)
- `migrations-privacy/` (`10/10` — `DAT-01`, `DAT-02`, `DAT-04`, `DAT-06`, `DAT-07`, `DAT-10`, `DAT-14` including semantic UU PDP / GDPR erasure)

Run standalone:
```bash
node tests/score_corpus.mjs --platform data
```
