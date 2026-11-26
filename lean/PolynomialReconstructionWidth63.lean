import PolynomialNormalization63
import GF128HostDegreeBudgetWork63
import GF128WordSchoolbookBitWork63

set_option autoImplicit false

/-! Accepted factor-degree budgets keep every manual reconstruction
accumulator within input degree plus one coefficient. This supports a
uniform source-shaped schoolbook charge for the later aggregate bound. -/
namespace Cryptopals.PolynomialReconstructionWidth63

open GF128WordPolynomial PolynomialNormalization63 GF128HostCertificate63
open GF128WordSchoolbookWork63 GF128WordSchoolbookBitWork63

abbrev Word := GF128Bit.Word
abbrev Factors := List (List Word × Nat)

theorem schoolbook_length_le_add_sub_one (left right : List Word) :
    (schoolbookMultiply left right).length ≤
      left.length + right.length - 1 := by
  cases left with
  | nil => simp [schoolbookMultiply]
  | cons first rest =>
      cases right with
      | nil => simp [schoolbookMultiply]
      | cons second tail =>
          have trimmed := GF128WordTraceLength63.trimWords_length_le
            (xorRows (second :: tail)
              (List.replicate ((first :: rest).length +
                (second :: tail).length - 1) 0) 0 (first :: rest))
          have sameLength := length_xorRows (second :: tail)
            (List.replicate ((first :: rest).length +
              (second :: tail).length - 1) 0) (first :: rest) 0
          rw [sameLength, List.length_replicate] at trimmed
          simpa only [schoolbookMultiply] using trimmed

theorem repeat_multiply_length_le (base : List Word)
    (basePositive : 0 < base.length) (count : Nat) (accumulator : List Word) :
    (repeatMultiply base count accumulator).length ≤
      accumulator.length + count * (base.length - 1) := by
  induction count generalizing accumulator with
  | zero => simp [repeatMultiply]
  | succ count ih =>
      have head := schoolbook_length_le_add_sub_one accumulator base
      have tail := ih (schoolbookMultiply accumulator base)
      rw [repeatMultiply]
      calc
        _ ≤ (schoolbookMultiply accumulator base).length +
              count * (base.length - 1) := tail
        _ ≤ accumulator.length + base.length - 1 +
              count * (base.length - 1) := Nat.add_le_add_right head _
        _ = accumulator.length + (count + 1) * (base.length - 1) := by
          have lengthEq : base.length = base.length - 1 + 1 := by omega
          rw [Nat.succ_mul]
          omega

theorem reconstruct_loop_length_le_weight (factors : Factors)
    (positive : ∀ entry ∈ factors, 0 < entry.1.length)
    (accumulator : List Word) :
    (reconstructLoop factors accumulator).length ≤
      accumulator.length + degreeWeight factors := by
  induction factors generalizing accumulator with
  | nil => simp [reconstructLoop, degreeWeight]
  | cons entry rest ih =>
      have first := positive entry List.mem_cons_self
      have later : ∀ x ∈ rest, 0 < x.1.length :=
        fun x member => positive x (List.mem_cons_of_mem _ member)
      have repeated := repeat_multiply_length_le entry.1 first entry.2 accumulator
      have tail := ih later (repeatMultiply entry.1 entry.2 accumulator)
      rw [reconstructLoop]
      simp only [degreeWeight]
      omega

theorem accepted_reconstruct_loop_width (remaining : Nat)
    (factors : Factors) (accepted : degreeBudget remaining factors = true)
    (leading : Word) :
    (reconstructLoop factors [leading]).length ≤ remaining + 1 := by
  have valid := degreeBudget_sound remaining factors accepted
  have bound := reconstruct_loop_length_le_weight factors
    (fun entry member => by
      have item := valid.2 entry member
      omega) [leading]
  rw [valid.1] at bound
  simpa only [List.length_singleton, Nat.add_comm] using bound

theorem accepted_reconstruct_width (remaining : Nat)
    (result : Result) (accepted : degreeBudget remaining result.entries = true) :
    (reconstruct result).length ≤ remaining + 1 := by
  have trimmed := GF128WordTraceLength63.trimWords_length_le
    (reconstructLoop result.entries [result.leading])
  have bound := accepted_reconstruct_loop_width remaining result.entries
    accepted result.leading
  rw [reconstruct]
  omega

def schoolbookCellCap (width : Nat) : Nat :=
  5 * width + width * width + (width * width) * (2 * width)

theorem schoolbook_cells_le_cap (left right : List Word) (width : Nat)
    (leftBound : left.length ≤ width) (rightBound : right.length ≤ width) :
    (schoolbookWithWork left right).cells ≤ schoolbookCellCap width := by
  have source := schoolbook_work_cells_le left right
  have sum : left.length + right.length - 1 ≤ 2 * width := by omega
  have product : left.length * right.length ≤ width * width :=
    Nat.mul_le_mul leftBound rightBound
  have triple := Nat.mul_le_mul product sum
  have doubled := Nat.mul_le_mul_left 2 sum
  unfold schoolbookCellCap
  omega

def schoolbookBitCap (width : Nat) : Nat :=
  width * width * (770 * 128)

theorem schoolbook_bits_le_cap (left right : List Word) (width : Nat)
    (leftBound : left.length ≤ width) (rightBound : right.length ≤ width) :
    (schoolbookWithBitWork left right).bitCharge ≤ schoolbookBitCap width := by
  have source := schoolbook_bit_charge_le_lengths left right
  have product := Nat.mul_le_mul leftBound rightBound
  exact source.trans (by
    simpa only [schoolbookBitCap] using
      Nat.mul_le_mul_right (770 * 128) product)

end Cryptopals.PolynomialReconstructionWidth63
