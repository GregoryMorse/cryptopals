import PolynomialCheckedRouteComposedWork63
import PolynomialCertificateEntryNormalizeWork63
import PolynomialDdfCheckedCellBudget63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Extend the checked-route accounted charge with the cached DDF control
cells and the certificate's repeated per-entry normalization.  The remaining
source-operation coverage and conversion joins are separate obligations. -/
namespace Cryptopals.PolynomialCheckedRouteExtendedWork63

open GF128WordPolynomial PolynomialNormalization63
open PolynomialCheckedRouteComposedWork63
open PolynomialCertificateEntryNormalizeWork63
open PolynomialDdfCheckedCellBudget63

abbrev Word := GF128Bit.Word

noncomputable def extendedCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  checkedRouteCharge value nonempty +
    checkedControlCells (normalized value nonempty) +
    normalizationCharge
      (PolynomialFinalSort63.factorNonzero value nonempty).entries

def extendedCap (length degree : Nat) : Nat :=
  checkedRouteCap length degree +
    (degree * (degree + 11) + degree * (degree + 2)) +
    degree * entryNormalizationCap degree

theorem extended_charge_le (value : List Word)
    (nonempty : trimWords value ≠ [])
    (degreeBound : (denote value).natDegree ≤ 4) :
    extendedCharge value nonempty ≤
      extendedCap value.length (denote value).natDegree := by
  have base := checked_route_charge_le value nonempty degreeBound
  have control := checked_control_cells_le (normalized value nonempty)
  change checkedControlCells (normalized value nonempty) ≤
    (denote (normalized value nonempty).value).natDegree *
      ((denote (normalized value nonempty).value).natDegree + 11) +
    (denote (normalized value nonempty).value).natDegree *
      ((denote (normalized value nonempty).value).natDegree + 2) at control
  rw [normalized_degree value nonempty] at control
  have entries := accepted_normalization_charge_le
    (PolynomialFinalSort63.factorNonzero value nonempty).entries
    (denote value).natDegree
    (PolynomialCertificateBudgetBridge63.accepted_result_budget_check value nonempty)
  unfold extendedCharge extendedCap
  exact Nat.add_le_add (Nat.add_le_add base control) entries

private theorem control_cap_four (degree : Nat) (small : degree ≤ 4) :
    degree * (degree + 11) + degree * (degree + 2) ≤ 84 := by
  interval_cases degree <;> decide +kernel

private theorem entry_cap_four (degree : Nat) (small : degree ≤ 4) :
    degree * entryNormalizationCap degree ≤
      4 * entryNormalizationCap 4 := by
  interval_cases degree <;> decide +kernel

theorem extended_cap_six_four_value :
    extendedCap 6 4 = 2544555801307744 := by
  decide +kernel

theorem chosen_checked_route_extended
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : Word)
    (aadBytes ciphertextBytes : Nat) (different : left₁ ≠ right₁) :
    let coefficients := GCMNonceReuse.authenticationPolynomialWords
      (GCM63FramedPolynomial.pythonFramed [aad]
        [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (GCM63FramedPolynomial.csharpFramed [aad]
        [right₁, right₂, right₃] aadBytes ciphertextBytes) tag
    ∃ (nonempty : trimWords coefficients ≠ []),
      PolynomialCertificateOuterWork63.factorManualOuter coefficients =
        some (PolynomialFinalSort63.factorNonzero coefficients nonempty) ∧
      extendedCharge coefficients nonempty ≤ extendedCap 6 4 := by
  dsimp only
  obtain ⟨nonempty, result, base⟩ :=
    chosen_checked_route_accounted aad left₁ left₂ left₃
      right₁ right₂ right₃ tag aadBytes ciphertextBytes different
  have degree := GCM63FieldDegreeCap.equal_frame_three_block_degree_le_four
    aad left₁ left₂ left₃ right₁ right₂ right₃ tag aadBytes ciphertextBytes
  let coefficients := GCMNonceReuse.authenticationPolynomialWords
    (GCM63FramedPolynomial.pythonFramed [aad]
      [left₁, left₂, left₃] aadBytes ciphertextBytes)
    (GCM63FramedPolynomial.csharpFramed [aad]
      [right₁, right₂, right₃] aadBytes ciphertextBytes) tag
  have control := checked_control_cells_le (normalized coefficients nonempty)
  change checkedControlCells (normalized coefficients nonempty) ≤
    (denote (normalized coefficients nonempty).value).natDegree *
      ((denote (normalized coefficients nonempty).value).natDegree + 11) +
    (denote (normalized coefficients nonempty).value).natDegree *
      ((denote (normalized coefficients nonempty).value).natDegree + 2) at control
  rw [normalized_degree coefficients nonempty] at control
  have boundedControl := control.trans (control_cap_four _ degree)
  have entries := accepted_normalization_charge_le
    (PolynomialFinalSort63.factorNonzero coefficients nonempty).entries
    (denote coefficients).natDegree
    (PolynomialCertificateBudgetBridge63.accepted_result_budget_check
      coefficients nonempty)
  have boundedEntries := entries.trans (entry_cap_four _ degree)
  refine ⟨nonempty, result, ?_⟩
  change checkedRouteCharge coefficients nonempty +
    checkedControlCells (normalized coefficients nonempty) +
      normalizationCharge
        (PolynomialFinalSort63.factorNonzero coefficients nonempty).entries ≤ _
  change _ ≤ checkedRouteCap 6 4 + 84 + 4 * entryNormalizationCap 4
  exact Nat.add_le_add (Nat.add_le_add base boundedControl) boundedEntries

end Cryptopals.PolynomialCheckedRouteExtendedWork63
