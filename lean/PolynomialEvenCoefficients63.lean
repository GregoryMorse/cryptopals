import YunSource63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Exact indexed odd-coefficient check and even-coefficient root list.
The ranges are those used in the Python/C# implementations. -/
namespace Cryptopals.PolynomialEvenCoefficients63

open GF128WordPolynomial GF128WordDivision GF128WordSquareFree

abbrev Word := GF128Bit.Word

def oddValues (value : List Word) : List Word :=
  (List.range (value.length / 2)).map fun index => value.getD (index * 2 + 1) 0

def evenValues (value : List Word) : List Word :=
  (List.range ((value.length + 1) / 2)).map fun index => value.getD (index * 2) 0

theorem odd_values_cons_cons (even odd : Word) (rest : List Word) :
    oddValues (even :: odd :: rest) = odd :: oddValues rest := by
  have size : (even :: odd :: rest).length / 2 = rest.length / 2 + 1 := by simp only [List.length_cons]; omega
  rw [oddValues, size, List.range_succ_eq_map, List.map_cons, List.map_map]
  simp only [Nat.zero_mul, Nat.zero_add, List.getD_cons_succ, List.getD_cons_zero]
  congr 1
  apply List.map_congr_left
  intro index _
  dsimp only [Function.comp_apply]
  have position : index.succ * 2 = (index * 2 + 1) + 1 := by omega
  rw [position]
  rfl

theorem even_values_cons_cons (even odd : Word) (rest : List Word) :
    evenValues (even :: odd :: rest) = even :: evenValues rest := by
  have size : ((even :: odd :: rest).length + 1) / 2 = (rest.length + 1) / 2 + 1 := by simp only [List.length_cons]; omega
  rw [evenValues, size, List.range_succ_eq_map, List.map_cons, List.map_map]
  simp only [Nat.zero_mul, List.getD_cons_zero]
  congr 1
  apply List.map_congr_left
  intro index _
  dsimp only [Function.comp_apply]
  have position : (index + 1) * 2 = index * 2 + 2 := by omega
  rw [position]
  rfl

def oddCheck (value : List Word) : Bool := (oddValues value).all (· == 0)

theorem odd_check_exact (value : List Word) : oddCheck value = true ↔ oddCoefficientsZero value := by
  match value with
  | [] => simp [oddCheck, oddValues, oddCoefficientsZero]
  | [_] => simp [oddCheck, oddValues, oddCoefficientsZero]
  | even :: odd :: rest =>
      simp only [oddCheck, odd_values_cons_cons, List.all_cons, Bool.and_eq_true, beq_iff_eq,
        oddCoefficientsZero]
      exact and_congr_right fun _ => odd_check_exact rest
  termination_by value.length

@[irreducible] def indexedRoot (value : List Word) : List Word :=
  trimWords ((evenValues value).map (GF128Bit.squareIter 127))

theorem even_root_exact (value : List Word) :
    (evenValues value).map (GF128Bit.squareIter 127) = squareRootWords value := by
  match value with
  | [] => rfl
  | [_] => simp [evenValues, squareRootWords]
  | even :: odd :: rest =>
      rw [even_values_cons_cons, List.map_cons, squareRootWords, even_root_exact rest]
  termination_by value.length

theorem indexed_root_exact (value : List Word) : indexedRoot value = trimWords (squareRootWords value) := by
  rw [indexedRoot, even_root_exact]

theorem indexed_root_canonical (value : List Word) : trimWords (indexedRoot value) = indexedRoot value := by
  rw [indexedRoot]
  exact trimWords_idempotent _

theorem indexed_root_square (value : List Word) (accepted : oddCheck value = true) :
    denote (indexedRoot value) ^ 2 = denote value := by
  rw [indexed_root_exact, denote_trimWords]
  exact squareRootWords_square value ((odd_check_exact value).mp accepted)

theorem terminal_check_passes (state : YunSource63.State) : oddCheck (YunSource63.loop state).finalState.algebra.repeated = true :=
  (odd_check_exact _).mpr (YunSource63.terminal_odd_zero state)

end Cryptopals.PolynomialEvenCoefficients63
