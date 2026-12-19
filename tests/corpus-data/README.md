# `sevia-data-security` 5-Stack Evaluation Corpus

Isolated, 1:1 balanced (`23` vulnerable / `23` hardened decoys = `46` cases) evaluation corpus for `skills/sevia-data-security/scripts/data-guard.cjs` covering:

- `postgresql/` (`6/6` — `DAT-01`, `DAT-02`, `DAT-03`, `DAT-04`, `DAT-09`)
- `mysql-mssql/` (`4/4` — `DAT-01`, `DAT-02`, `DAT-09`)
- `redis-valkey/` (`4/4` — `DAT-05`)
- `mongodb-search/` (`3/3` — `DAT-06`)
- `migrations-privacy/` (`6/6` — `DAT-02`, `DAT-04`, `DAT-07`, `DAT-10`, `DAT-14` including semantic UU PDP / GDPR erasure)

Run standalone:
```bash
node tests/score_corpus.mjs --platform data
```
