"""Build and audit the exact iteration count of the default LLL reducer."""

import check_lll_quality_proofs as lll


if __name__ == "__main__":
    lll.AUDITS = {"AuditLllIterationAccounting": "lll-iteration-accounting62-proofs.json"}
    lll.main()
