"""Build and audit the default LLL reducer's compact trace check."""

import check_lll_quality_proofs as lll


if __name__ == "__main__":
    lll.AUDITS = {"AuditLllCompactTrace": "lll-compact-trace62-proofs.json"}
    lll.main()
