import PolynomialPostcondition63
import PolynomialEdfPublicFactorWords63

set_option autoImplicit false
set_option Elab.async false

/-! Identify the two executable factorization call paths. This module
does not claim their operation traces or leaf lists are equal. -/
namespace Cryptopals.PolynomialCheckedRouteAudit63

open GF128WordPolynomial GF128WordDivision

theorem normalization_entries_are_pipeline (value : List GF128Bit.Word)
    (nonempty : trimWords value ≠ []) :
    PolynomialNormalization63.factors value nonempty =
      PolynomialNormalization63.asEntries
        (PolynomialFactorPipeline63.monicRun
          (PolynomialNormalization63.normalized value nonempty)) :=
  rfl

theorem accepted_checked_route (value : List GF128Bit.Word)
    (nonempty : trimWords value ≠ []) :
    PolynomialPostcondition63.factor value = some
      ({ leading := (trimWords value).getLast nonempty,
         entries := PolynomialFinalSort63.sort
           (PolynomialNormalization63.asEntries
             (PolynomialFactorPipeline63.monicRun
               (PolynomialNormalization63.normalized value nonempty))) } :
        PolynomialNormalization63.Result) := by
  rw [PolynomialPostcondition63.factor_accepts value nonempty]
  simp [PolynomialFinalSort63.factorNonzero,
    PolynomialNormalization63.factorNonzero,
    PolynomialNormalization63.factors]

theorem reference_factor_words_route (value : List GF128Bit.Word)
    (nonempty : trimWords value ≠ []) :
    GF128WordFullFactorization.factorWords value nonempty =
      GF128WordFullFactorization.factorMonicWords
        (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty).value
        (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty).nonempty
        (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty).monic :=
  PolynomialEdfPublicFactorWords63.factor_words_uses_normalized_input
    value nonempty

end Cryptopals.PolynomialCheckedRouteAudit63
