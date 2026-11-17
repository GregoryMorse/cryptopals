"""Build and audit the compact LLL trace checker's structural work bound."""

import check_lll_quality_proofs as lll


if __name__ == "__main__":
    lll.AUDITS = {"AuditLllCompactTraceWork": "lll-compact-trace-work62-proofs.json"}
    lll.main()
