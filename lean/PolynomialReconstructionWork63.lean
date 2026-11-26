import PolynomialReconstructionWidth63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Source-shaped cell and bit charges for repeated manual schoolbook
reconstruction under an accepted finite factor-degree budget. -/
namespace Cryptopals.PolynomialReconstructionWork63

open GF128WordPolynomial PolynomialNormalization63 GF128HostCertificate63
open GF128WordSchoolbookWork63 GF128WordSchoolbookBitWork63
open PolynomialReconstructionWidth63

abbrev Word := GF128Bit.Word
abbrev Factors := List (List Word × Nat)

structure Work where
  result : List Word
  cells : Nat
  bits : Nat
  calls : Nat

def repeatWithWork (base : List Word) : Nat → List Word → Work
  | 0, accumulator => ⟨accumulator, 0, 0, 0⟩
  | count + 1, accumulator =>
      let later := repeatWithWork base count (schoolbookMultiply accumulator base)
      ⟨later.result,
        (schoolbookWithWork accumulator base).cells + later.cells,
        (schoolbookWithBitWork accumulator base).bitCharge + later.bits,
        1 + later.calls⟩

theorem repeat_with_work_result (base : List Word) (count : Nat)
    (accumulator : List Word) :
    (repeatWithWork base count accumulator).result =
      repeatMultiply base count accumulator := by
  induction count generalizing accumulator with
  | zero => rfl
  | succ count ih =>
      simpa only [repeatWithWork, repeatMultiply] using
        ih (schoolbookMultiply accumulator base)

theorem repeat_with_work_calls (base : List Word) (count : Nat)
    (accumulator : List Word) :
    (repeatWithWork base count accumulator).calls = count := by
  induction count generalizing accumulator with
  | zero => rfl
  | succ count ih =>
      simp only [repeatWithWork, ih]
      omega

theorem repeat_with_work_le (base : List Word) (count : Nat)
    (accumulator : List Word) (width : Nat)
    (basePositive : 0 < base.length) (baseBound : base.length ≤ width)
    (budget : accumulator.length + count * (base.length - 1) ≤ width) :
    (repeatWithWork base count accumulator).cells ≤
        count * schoolbookCellCap width ∧
      (repeatWithWork base count accumulator).bits ≤
        count * schoolbookBitCap width := by
  induction count generalizing accumulator with
  | zero => simp [repeatWithWork]
  | succ count ih =>
      have accumulatorBound : accumulator.length ≤ width := by omega
      have headCells := schoolbook_cells_le_cap accumulator base width
        accumulatorBound baseBound
      have headBits := schoolbook_bits_le_cap accumulator base width
        accumulatorBound baseBound
      have nextLength := schoolbook_length_le_add_sub_one accumulator base
      have nextBudget :
          (schoolbookMultiply accumulator base).length +
            count * (base.length - 1) ≤ width := by
        have lengthEq : base.length = base.length - 1 + 1 := by omega
        simp only [Nat.succ_mul] at budget
        omega
      have tail := ih (schoolbookMultiply accumulator base) nextBudget
      simp only [repeatWithWork, Nat.succ_mul]
      constructor <;> omega

def reconstructWithWork : Factors → List Word → Work
  | [], accumulator => ⟨accumulator, 0, 0, 0⟩
  | entry :: rest, accumulator =>
      let repeated := repeatWithWork entry.1 entry.2 accumulator
      let later := reconstructWithWork rest repeated.result
      ⟨later.result, repeated.cells + later.cells,
        repeated.bits + later.bits, repeated.calls + later.calls⟩

theorem reconstruct_with_work_result (factors : Factors)
    (accumulator : List Word) :
    (reconstructWithWork factors accumulator).result =
      reconstructLoop factors accumulator := by
  induction factors generalizing accumulator with
  | nil => rfl
  | cons entry rest ih =>
      simpa only [reconstructWithWork, reconstructLoop,
        repeat_with_work_result] using
        ih (repeatMultiply entry.1 entry.2 accumulator)

theorem reconstruct_with_work_calls (factors : Factors)
    (accumulator : List Word) :
    (reconstructWithWork factors accumulator).calls =
      reconstructionMultiplications factors := by
  induction factors generalizing accumulator with
  | nil => rfl
  | cons entry rest ih =>
      simp only [reconstructWithWork, reconstructionMultiplications,
        repeat_with_work_calls, ih]

theorem factor_length_le_weight_add_one (factors : Factors)
    (positive : ∀ entry ∈ factors, 0 < entry.2 ∧ 1 < entry.1.length)
    (entry : List Word × Nat) (member : entry ∈ factors) :
    entry.1.length ≤ degreeWeight factors + 1 := by
  induction factors with
  | nil => cases member
  | cons first rest ih =>
      have firstValid := positive first List.mem_cons_self
      have restValid : ∀ x ∈ rest, 0 < x.2 ∧ 1 < x.1.length :=
        fun x found => positive x (List.mem_cons_of_mem _ found)
      rcases List.mem_cons.mp member with same | later
      · subst entry
        have oneLe : 1 ≤ first.2 := by omega
        have degreeLe : first.1.length - 1 ≤
            first.2 * (first.1.length - 1) := by
          calc
            _ = 1 * (first.1.length - 1) := by simp
            _ ≤ first.2 * (first.1.length - 1) :=
              Nat.mul_le_mul_right _ oneLe
        simp only [degreeWeight]
        omega
      · have tail := ih restValid later
        simp only [degreeWeight]
        omega

theorem reconstruct_with_work_le (factors : Factors)
    (valid : ∀ entry ∈ factors, 0 < entry.2 ∧ 1 < entry.1.length)
    (width : Nat)
    (factorBound : ∀ entry ∈ factors, entry.1.length ≤ width)
    (accumulator : List Word)
    (budget : accumulator.length + degreeWeight factors ≤ width) :
    (reconstructWithWork factors accumulator).cells ≤
        reconstructionMultiplications factors * schoolbookCellCap width ∧
      (reconstructWithWork factors accumulator).bits ≤
        reconstructionMultiplications factors * schoolbookBitCap width := by
  induction factors generalizing accumulator with
  | nil => simp [reconstructWithWork]
  | cons entry rest ih =>
      have first := valid entry List.mem_cons_self
      have laterValid : ∀ x ∈ rest, 0 < x.2 ∧ 1 < x.1.length :=
        fun x found => valid x (List.mem_cons_of_mem _ found)
      have firstBound := factorBound entry List.mem_cons_self
      have laterBound : ∀ x ∈ rest, x.1.length ≤ width :=
        fun x found => factorBound x (List.mem_cons_of_mem _ found)
      have headBudget :
          accumulator.length + entry.2 * (entry.1.length - 1) ≤ width := by
        simp only [degreeWeight] at budget
        omega
      have head := repeat_with_work_le entry.1 entry.2 accumulator width
        (by omega) firstBound headBudget
      have nextBudget :
          (repeatWithWork entry.1 entry.2 accumulator).result.length +
            degreeWeight rest ≤ width := by
        rw [repeat_with_work_result]
        have length := repeat_multiply_length_le entry.1
          (by omega) entry.2 accumulator
        simp only [degreeWeight] at budget
        omega
      have tail := ih laterValid laterBound
        (repeatWithWork entry.1 entry.2 accumulator).result nextBudget
      simp only [reconstructWithWork, reconstructionMultiplications,
        Nat.add_mul]
      constructor <;> omega

theorem accepted_reconstruction_work_le_degree (remaining : Nat)
    (factors : Factors) (accepted : degreeBudget remaining factors = true)
    (leading : Word) :
    (reconstructWithWork factors [leading]).cells ≤
        remaining * schoolbookCellCap (remaining + 1) ∧
      (reconstructWithWork factors [leading]).bits ≤
        remaining * schoolbookBitCap (remaining + 1) := by
  have valid := degreeBudget_sound remaining factors accepted
  have factorBound : ∀ entry ∈ factors, entry.1.length ≤ remaining + 1 := by
    intro entry member
    have bound := factor_length_le_weight_add_one factors valid.2 entry member
    rw [valid.1] at bound
    exact bound
  have budget : ([leading] : List Word).length + degreeWeight factors ≤
      remaining + 1 := by
    rw [valid.1]
    simp only [List.length_singleton]
    omega
  have work := reconstruct_with_work_le factors valid.2
    (remaining + 1) factorBound [leading] budget
  have calls := degreeBudget_bounds_reconstruction remaining factors accepted
  exact ⟨work.1.trans (Nat.mul_le_mul_right _ calls),
    work.2.trans (Nat.mul_le_mul_right _ calls)⟩

end Cryptopals.PolynomialReconstructionWork63
