import GCM63ChosenCheckedCostCap
import PolynomialCheckedSourceSelectorAggregateBitWork63

set_option autoImplicit false
set_option Elab.async false

/-! Attach the checked EDF selector-tree field charge to the actual
three-block transcript, alongside the existing source-route subtotals. -/
namespace Cryptopals.GCM63ChosenSourceSelectorBitWork

open GCM63FieldDegreeCap GCM63FramedPolynomial GCMNonceReuse
open GCM63ChosenCheckedCostCap GF128WordPolynomial PolynomialNormalization63
open PolynomialCheckedCachedDdfAccount63
open PolynomialCheckedSourceEdfAggregate63
open PolynomialCheckedSourceSelectorAggregateBitWork63

theorem chosen_checked_selector_numeric
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : GF128Bit.Word)
    (aadBytes ciphertextBytes : Nat)
    (nonempty : trimWords (authenticationPolynomialWords
      (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
      tag) ≠ []) :
    checkedSourceSelectorBitCharge
      (normalized (authenticationPolynomialWords
        (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
        (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
        tag) nonempty) ≤ 2542052761313280 := by
  let coefficients := authenticationPolynomialWords
    (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
    (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
    tag
  have degree : (denote coefficients).natDegree ≤ 4 :=
    equal_frame_three_block_degree_le_four aad left₁ left₂ left₃
      right₁ right₂ right₃ tag aadBytes ciphertextBytes
  apply checked_source_selector_bit_charge_le_degree_four
  rw [normalized_degree coefficients nonempty]
  exact degree

theorem chosen_checked_cost_with_selector_from_first_difference
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : GF128Bit.Word)
    (aadBytes ciphertextBytes : Nat) (different : left₁ ≠ right₁) :
    let coefficients := authenticationPolynomialWords
      (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
      tag
    ∃ (nonempty : trimWords coefficients ≠ []),
      checkedSourceAndOutputCharge coefficients nonempty ≤ 49096988 ∧
      checkedSourceEdfCharge (normalized coefficients nonempty) ≤ 6138332472 ∧
      checkedSourceSelectorBitCharge (normalized coefficients nonempty) ≤
        2542052761313280 := by
  dsimp only
  obtain ⟨nonempty, source, edf⟩ :=
    chosen_checked_cost_from_first_difference aad left₁ left₂ left₃
      right₁ right₂ right₃ tag aadBytes ciphertextBytes different
  exact ⟨nonempty, source, edf,
    chosen_checked_selector_numeric aad left₁ left₂ left₃ right₁ right₂
      right₃ tag aadBytes ciphertextBytes nonempty⟩

end Cryptopals.GCM63ChosenSourceSelectorBitWork
