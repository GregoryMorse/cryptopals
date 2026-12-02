import PolynomialCheckedRouteExtendedWork63
import PolynomialCertificateTraceWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! The accepted certificate's executed, branch-sensitive trace is covered
by the checked-route accounted sum, apart from one terminal zero test. This
does not yet prove coverage for the entire factorization pipeline. -/
namespace Cryptopals.PolynomialCheckedRouteCertificateTraceJoin63

open GF128WordPolynomial PolynomialNormalization63
open PolynomialCheckedRouteExtendedWork63
open PolynomialCertificateTraceWork63
open PolynomialCertificateEntryNormalizeWork63

abbrev Word := GF128Bit.Word

theorem certificate_trace_within_extended (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (certificateTrace value
      (PolynomialFinalSort63.factorNonzero value nonempty)).2 ≤
      extendedCharge value nonempty + 1 := by
  have accepted :=
    PolynomialCertificateBudgetBridge63.accepted_result_budget_check
      value nonempty
  have trace := accepted_budget_check_trace
    (PolynomialFinalSort63.factorNonzero value nonempty).entries
    (denote value).natDegree accepted
  rw [accepted_certificate_trace_charge]
  rw [PolynomialPostcondition63.input_degree value nonempty]
  rw [trace]
  unfold extendedCharge
    PolynomialCheckedRouteComposedWork63.checkedRouteCharge
  dsimp only
  omega

theorem chosen_certificate_trace_join
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : Word)
    (aadBytes ciphertextBytes : Nat) (different : left₁ ≠ right₁) :
    let coefficients := GCMNonceReuse.authenticationPolynomialWords
      (GCM63FramedPolynomial.pythonFramed [aad]
        [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (GCM63FramedPolynomial.csharpFramed [aad]
        [right₁, right₂, right₃] aadBytes ciphertextBytes) tag
    ∃ (nonempty : trimWords coefficients ≠ []),
      (factorWithCertificateTrace coefficients).1 =
        some (PolynomialFinalSort63.factorNonzero coefficients nonempty) ∧
      (certificateTrace coefficients
        (PolynomialFinalSort63.factorNonzero coefficients nonempty)).2 ≤
          extendedCap 6 4 + 1 := by
  dsimp only
  obtain ⟨nonempty, _, cap⟩ :=
    chosen_checked_route_extended aad left₁ left₂ left₃
      right₁ right₂ right₃ tag aadBytes ciphertextBytes different
  refine ⟨nonempty, ?_, ?_⟩
  · rw [factor_with_certificate_trace_result,
      PolynomialCertificateOuterWork63.factor_manual_outer_eq_public]
    exact PolynomialPostcondition63.factor_accepts _ nonempty
  · exact (certificate_trace_within_extended _ nonempty).trans
      (Nat.add_le_add_right cap 1)

end Cryptopals.PolynomialCheckedRouteCertificateTraceJoin63