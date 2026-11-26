import GF128Bit

set_option autoImplicit false

namespace Cryptopals.GF128BitWork63

open GF128Bit

structure MultiplyWork where
  result : Word
  rounds : Nat
  wordShifts : Nat
  wordXors : Nat
  wordSelections : Nat
  bitReads : Nat

/-- The same early-exit recurrence as `multiplyWhile`, charging the two
    shifts, two XORs, two selections and two bit reads in each active round. -/
def multiplyWhileWithWork : Nat → Word → Word → Word → MultiplyWork
  | 0, result, _, _ => ⟨result, 0, 0, 0, 0, 0⟩
  | fuel + 1, result, left, right =>
      if right = 0 then ⟨result, 0, 0, 0, 0, 0⟩
      else
        let later := multiplyWhileWithWork fuel
          (result ^^^ selected (right.getLsbD 0) left)
          (timesX left) (right >>> 1)
        ⟨later.result, later.rounds + 1,
          later.wordShifts + 2, later.wordXors + 2,
          later.wordSelections + 2, later.bitReads + 2⟩

theorem multiply_while_work_result (fuel : Nat)
    (result left right : Word) :
    (multiplyWhileWithWork fuel result left right).result =
      multiplyWhile fuel result left right := by
  induction fuel generalizing result left right with
  | zero => rfl
  | succ fuel ih =>
      by_cases empty : right = 0
      · simp [multiplyWhileWithWork, multiplyWhile, empty]
      · simpa only [multiplyWhileWithWork, multiplyWhile, empty,
          ite_false] using ih
            (result ^^^ selected (right.getLsbD 0) left)
            (timesX left) (right >>> 1)

theorem multiply_while_work_rounds_le (fuel : Nat)
    (result left right : Word) :
    (multiplyWhileWithWork fuel result left right).rounds ≤ fuel := by
  induction fuel generalizing result left right with
  | zero => simp [multiplyWhileWithWork]
  | succ fuel ih =>
      by_cases empty : right = 0
      · simp [multiplyWhileWithWork, empty]
      · have tail := ih
          (result ^^^ selected (right.getLsbD 0) left)
          (timesX left) (right >>> 1)
        simp only [multiplyWhileWithWork, empty, ite_false]
        omega

theorem multiply_while_work_primitive_counts (fuel : Nat)
    (result left right : Word) :
    let work := multiplyWhileWithWork fuel result left right
    work.wordShifts = 2 * work.rounds ∧
      work.wordXors = 2 * work.rounds ∧
      work.wordSelections = 2 * work.rounds ∧
      work.bitReads = 2 * work.rounds := by
  induction fuel generalizing result left right with
  | zero => simp [multiplyWhileWithWork]
  | succ fuel ih =>
      by_cases empty : right = 0
      · simp [multiplyWhileWithWork, empty]
      · have tail := ih
          (result ^^^ selected (right.getLsbD 0) left)
          (timesX left) (right >>> 1)
        simp only [multiplyWhileWithWork, empty, ite_false]
        rcases tail with ⟨shifts, xors, selections, reads⟩
        constructor
        · omega
        constructor
        · omega
        constructor
        · omega
        · omega

/-- A conservative bit-position charge: each word shift, XOR or selection
    touches at most 128 positions; a bit read touches one position. -/
def bitUnits (work : MultiplyWork) : Nat :=
  128 * work.wordShifts + 128 * work.wordXors +
    128 * work.wordSelections + work.bitReads

theorem multiply_while_bit_units_eq (fuel : Nat)
    (result left right : Word) :
    bitUnits (multiplyWhileWithWork fuel result left right) =
      770 * (multiplyWhileWithWork fuel result left right).rounds := by
  obtain ⟨shifts, xors, selections, reads⟩ :=
    multiply_while_work_primitive_counts fuel result left right
  simp only [bitUnits, shifts, xors, selections, reads]
  omega

def multiplyWithWork (left right : Word) : MultiplyWork :=
  multiplyWhileWithWork 128 0 left right

theorem multiply_work_result (left right : Word) :
    (multiplyWithWork left right).result = multiply left right := by
  rw [multiplyWithWork, multiply_while_work_result,
    multiplyWhile_eq_multiplyFuel]
  rfl

theorem multiply_work_bit_units_le (left right : Word) :
    bitUnits (multiplyWithWork left right) ≤ 770 * 128 := by
  rw [multiplyWithWork, multiply_while_bit_units_eq]
  have rounds := multiply_while_work_rounds_le 128 0 left right
  exact Nat.mul_le_mul_left 770 rounds

end Cryptopals.GF128BitWork63
