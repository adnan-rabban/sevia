# sevia Cloud, Container, IaC & CI/CD Evaluation Corpus (`corpus-cloud`)

Balanced, isolated 5-stack evaluation corpus for `skills/sevia-cloud-security/scripts/cloud-guard.cjs` (`60` cases: `30` vulnerable / `30` safe_decoy, `0` co-located vulnerable files).

- **Stacks:** `terraform` (`8/8`), `cloud-iam` (`6/6`), `kubernetes` (`7/7`), `docker-compose` (`4/4`), `ci-cd-gitops` (`5/5`)
- **Tiers:** `red_flag_high` (`28`), `entry_point_only` (`1`), `out_of_scope_semantic` (`1`), `safe_decoy` (`30`)
- **Run:** `node tests/score_corpus.mjs --platform cloud`
