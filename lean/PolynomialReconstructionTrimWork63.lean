import PolynomialReconstructionWork63
import GF128WordTrimWork63

set_option autoImplicit false

/-! Join the accepted repeated schoolbook work with the final canonical
trim performed by `reconstruct`. The bit charge prices each zero-word
comparison conservatively at 128 bit positions. -/
namespace Cryptopals.PolynomialReconstructionTrimWork63

open GF128WordPolynomial PolynomialNormalization63 GF128HostCertificate63
open GF128WordTrimWork63 PolynomialReconstructionWidth63
open PolynomialReconstructionWork63

abbrev Word := GF128Bit.Word
abbrev Factors := List (List Word × Nat)

def finalTrimWork (factors : Factors) (leading : Word) : TrimWork :=
  trimWithWork (reconstructWithWork factors [leading]).result

theorem final_trim_work_result (factors : Factors) (leading : Word) :
    (finalTrimWork factors leading).result =
      reconstruct ⟨leading, factors⟩ := by
  unfold finalTrimWork
  rw [trim_with_work_result, reconstruct_with_work_result]
  rw [PolynomialNormalization63.reconstruct]

theorem accepted_final_trim_input_width (remaining : Nat)
    (factors : Factors) (accepted : degreeBudget remaining factors = true)
    (leading : Word) :
    (reconstructWithWork factors [leading]).result.length ≤ remaining + 1 := by
  rw [reconstruct_with_work_result]
  exact accepted_reconstruct_loop_width remaining factors accepted leading

theorem accepted_final_trim_cells_le_degree (remaining : Nat)
    (factors : Factors) (accepted : degreeBudget remaining factors = true)
    (leading : Word) :
    trimCellCharge (reconstructWithWork factors [leading]).result ≤
      2 * (remaining + 1) + 1 := by
  have cells := trim_cell_charge_le
    (reconstructWithWork factors [leading]).result
  have width := accepted_final_trim_input_width remaining factors accepted leading
  omega

def reconstructionWithTrimCells (factors : Factors) (leading : Word) : Nat :=
  (reconstructWithWork factors [leading]).cells +
    trimCellCharge (reconstructWithWork factors [leading]).result

theorem accepted_reconstruction_with_trim_cells_le_degree (remaining : Nat)
    (factors : Factors) (accepted : degreeBudget remaining factors = true)
    (leading : Word) :
    reconstructionWithTrimCells factors leading ≤
      remaining * schoolbookCellCap (remaining + 1) +
        2 * (remaining + 1) + 1 := by
  have schoolbook := (accepted_reconstruction_work_le_degree
    remaining factors accepted leading).1
  have trim := accepted_final_trim_cells_le_degree
    remaining factors accepted leading
  unfold reconstructionWithTrimCells
  omega

def reconstructionWithTrimBits (factors : Factors) (leading : Word) : Nat :=
  (reconstructWithWork factors [leading]).bits +
    128 * (finalTrimWork factors leading).zeroComparisons

theorem accepted_reconstruction_with_trim_bits_le_degree (remaining : Nat)
    (factors : Factors) (accepted : degreeBudget remaining factors = true)
    (leading : Word) :
    reconstructionWithTrimBits factors leading ≤
      remaining * schoolbookBitCap (remaining + 1) +
        128 * (remaining + 1) := by
  have schoolbook := (accepted_reconstruction_work_le_degree
    remaining factors accepted leading).2
  have width := accepted_final_trim_input_width remaining factors accepted leading
  have zero : (finalTrimWork factors leading).zeroComparisons =
      (reconstructWithWork factors [leading]).result.length :=
    trim_with_work_zero_comparisons _
  unfold reconstructionWithTrimBits
  rw [zero]
  omega

end Cryptopals.PolynomialReconstructionTrimWork63
