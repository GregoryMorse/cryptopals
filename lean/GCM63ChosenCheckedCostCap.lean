import GCM63FieldDegreeCap
import PolynomialCheckedCachedDdfAccount63
import PolynomialCheckedSourceEdfAggregate63

set_option autoImplicit false
set_option Elab.async false

/-! Specialize the actual checked cached-DDF and output-list charges to the
three-ciphertext-block transcript, independent of the transcript values. -/
namespace Cryptopals.GCM63ChosenCheckedCostCap

open GCM63FieldDegreeCap GCM63FramedPolynomial GCMNonceReuse
open PolynomialCheckedCachedDdfAccount63 GF128WordPolynomial
open PolynomialCheckedSourceEdfAggregate63 PolynomialNormalization63

private theorem cap_le_four (degree : Nat) (small : degree ≤ 4) :
    checkedSourceAndOutputCap degree ≤ checkedSourceAndOutputCap 4 := by
  interval_cases degree <;> decide +kernel

/-- This subtotal counts the checked cached-DDF source cells, listed XOR-bit
charges, and output-list cells. EDF and the final certificate are separate. -/
theorem checked_source_output_cap_four_value :
    checkedSourceAndOutputCap 4 = 49096988 := by
  decide +kernel

private theorem edf_cap_le_four (degree : Nat) (small : degree ≤ 4) :
    localCap degree ≤ localCap 4 := by
  interval_cases degree <;> decide +kernel

theorem checked_edf_local_cap_four_value : localCap 4 = 767291559 := by
  decide +kernel

theorem chosen_checked_source_and_output_le_four
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : GF128Bit.Word)
    (aadBytes ciphertextBytes : Nat)
    (nonempty : trimWords (authenticationPolynomialWords
      (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
      tag) ≠ []) :
    checkedSourceAndOutputCharge
      (authenticationPolynomialWords
        (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
        (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
        tag) nonempty ≤ checkedSourceAndOutputCap 4 := by
  let coefficients := authenticationPolynomialWords
    (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
    (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
    tag
  have degree : (denote coefficients).natDegree ≤ 4 :=
    equal_frame_three_block_degree_le_four aad left₁ left₂ left₃
      right₁ right₂ right₃ tag aadBytes ciphertextBytes
  exact (checked_source_and_output_charge_le coefficients nonempty).trans
    (cap_le_four _ degree)

theorem chosen_checked_source_and_output_numeric
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : GF128Bit.Word)
    (aadBytes ciphertextBytes : Nat)
    (nonempty : trimWords (authenticationPolynomialWords
      (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
      tag) ≠ []) :
    checkedSourceAndOutputCharge
      (authenticationPolynomialWords
        (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
        (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
        tag) nonempty ≤ 49096988 := by
  simpa only [checked_source_output_cap_four_value] using
    chosen_checked_source_and_output_le_four aad left₁ left₂ left₃
      right₁ right₂ right₃ tag aadBytes ciphertextBytes nonempty

/-- Aggregate the actual source EDF selector/list and quotient-division bit
charges across every layer and bucket of the checked factorization path. -/
theorem chosen_checked_edf_subtotal_numeric
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : GF128Bit.Word)
    (aadBytes ciphertextBytes : Nat)
    (nonempty : trimWords (authenticationPolynomialWords
      (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
      tag) ≠ []) :
    checkedSourceEdfCharge
      (normalized (authenticationPolynomialWords
        (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
        (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
        tag) nonempty) ≤ 6138332472 := by
  let coefficients := authenticationPolynomialWords
    (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
    (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
    tag
  have degree : (denote coefficients).natDegree ≤ 4 :=
    equal_frame_three_block_degree_le_four aad left₁ left₂ left₃
      right₁ right₂ right₃ tag aadBytes ciphertextBytes
  have source := checked_source_edf_charge_le_degree
    (normalized coefficients nonempty)
  rw [normalized_degree coefficients nonempty] at source
  have cap := edf_cap_le_four _ degree
  calc
    checkedSourceEdfCharge (normalized coefficients nonempty) ≤
        2 * (denote coefficients).natDegree *
          localCap (denote coefficients).natDegree := source
    _ ≤ 8 * localCap 4 := by
      exact Nat.mul_le_mul (by omega : 2 * (denote coefficients).natDegree ≤ 8) cap
    _ = 6138332472 := by rw [checked_edf_local_cap_four_value]

theorem chosen_checked_cost_from_first_difference
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : GF128Bit.Word)
    (aadBytes ciphertextBytes : Nat) (different : left₁ ≠ right₁) :
    let coefficients := authenticationPolynomialWords
      (pythonFramed [aad] [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (csharpFramed [aad] [right₁, right₂, right₃] aadBytes ciphertextBytes)
      tag
    ∃ (nonempty : trimWords coefficients ≠ []),
      checkedSourceAndOutputCharge coefficients nonempty ≤ 49096988 ∧
      checkedSourceEdfCharge (normalized coefficients nonempty) ≤ 6138332472 := by
  dsimp only
  have nonempty := equal_frame_three_block_nonempty aad left₁ left₂ left₃
    right₁ right₂ right₃ tag aadBytes ciphertextBytes different
  exact ⟨nonempty,
    chosen_checked_source_and_output_numeric aad left₁ left₂ left₃
      right₁ right₂ right₃ tag aadBytes ciphertextBytes nonempty,
    chosen_checked_edf_subtotal_numeric aad left₁ left₂ left₃
      right₁ right₂ right₃ tag aadBytes ciphertextBytes nonempty⟩

end Cryptopals.GCM63ChosenCheckedCostCap
