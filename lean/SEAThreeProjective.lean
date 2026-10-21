import SEAThree
import Mathlib.Data.Finset.Card

/-! Kernel-checked classification of the four projective three-torsion
    directions under every invertible 2-by-2 matrix over F_3. These are
    exactly the finite cases enumerated by the Python/C# Atkin branch. -/
namespace Cryptopals.SEAThreeProjective

private def pointX (point : Fin 4) : ZMod 3 :=
  if point = 0 then 0 else 1

private def pointY (point : Fin 4) : ZMod 3 :=
  if point = 0 then 1 else (point.val - 1 : Nat)

private theorem finiteInverse_correct (x : ZMod 3) (nonzero : x ≠ 0) :
    x * (if x = 1 then 1 else 2) = 1 := by
  have finite : ∀ value : ZMod 3, value ≠ 0 →
      value * (if value = 1 then 1 else 2) = 1 := by decide
  exact finite x nonzero

theorem finiteSlope_eq_div (x y : ZMod 3) (nonzero : x ≠ 0) :
    y * (if x = 1 then 1 else 2) = y / x := by
  have product := finiteInverse_correct x nonzero
  have inverse : (if x = 1 then (1 : ZMod 3) else 2) = x⁻¹ := by
    calc
      (if x = 1 then (1 : ZMod 3) else 2) =
          (x⁻¹ * x) * (if x = 1 then 1 else 2) := by
            rw [inv_mul_cancel₀ nonzero]; ring
      _ = x⁻¹ * (x * (if x = 1 then 1 else 2)) := by ring
      _ = x⁻¹ := by rw [product]; ring
  rw [inverse, div_eq_mul_inv]

def image (a b c d : ZMod 3) (point : Fin 4) : Fin 4 :=
  let x := a * pointX point + b * pointY point
  let y := c * pointX point + d * pointY point
  if x = 0 then 0 else
    let slope := y * (if x = 1 then 1 else 2)
    ⟨1 + slope.val, by have := slope.val_lt; omega⟩

def fixedCount (a b c d : ZMod 3) (power : Nat) : Nat :=
  (Finset.univ.filter (fun point : Fin 4 =>
    (image a b c d)^[power] point = point)).card

example : image 0 1 2 0 0 = 1 := by decide

example : fixedCount 0 1 2 0 1 = 0 := by
  unfold fixedCount image pointX pointY
  decide

theorem determinant_one_trace_zero_iff_two_two :
    ∀ a b c d : ZMod 3,
      a * d - b * c = 1 →
      (a + d = 0 ↔ fixedCount a b c d 1 = 0 ∧
        fixedCount a b c d 2 = 4) := by
  decide

theorem determinant_two_trace_zero_iff_one_one_two :
    ∀ a b c d : ZMod 3,
      a * d - b * c = 2 →
      (a + d = 0 ↔ fixedCount a b c d 1 = 2 ∧
        fixedCount a b c d 2 = 4) := by
  decide

theorem determinant_two_four_cycle_trace_nonzero :
    ∀ a b c d : ZMod 3,
      a * d - b * c = 2 →
      fixedCount a b c d 1 = 0 →
      fixedCount a b c d 2 = 0 →
      a + d ≠ 0 := by
  decide

/-- The determinant class is exactly the parity of the permutation of
    the four projective directions: identity, 3-cycle, and double
    transposition are even. This is the finite group-theoretic ingredient
    in the level-three discriminant route to `det(Frob) = p mod 3`. -/
theorem determinant_one_iff_even_cycle_type :
    ∀ a b c d : ZMod 3,
      a * d - b * c ≠ 0 →
      (a * d - b * c = 1 ↔
        fixedCount a b c d 1 = 4 ∨
        fixedCount a b c d 1 = 1 ∨
        (fixedCount a b c d 1 = 0 ∧
          fixedCount a b c d 2 = 4)) := by
  decide

/-- A fixed projective line gives an F₃ eigenvalue, whose square is one.
    This is the finite algebra behind the level-three Elkies trace formula. -/
theorem fixed_line_trace_candidates :
    ∀ a b c d : ZMod 3,
      a * d - b * c ≠ 0 →
      ∀ line : Fin 4, image a b c d line = line →
        ∃ lambda : ZMod 3, lambda ≠ 0 ∧
          a + d = lambda * (1 + (a * d - b * c)) := by
  decide

theorem eigenvector_trace_formula :
    ∀ a b c d lambda u v : ZMod 3,
      a * d - b * c ≠ 0 →
      (u ≠ 0 ∨ v ≠ 0) →
      a * u + b * v = lambda * u →
      c * u + d * v = lambda * v →
      a + d = lambda * (1 + (a * d - b * c)) := by
  decide

/-- In determinant class two, a negative eigenline forces a second,
    positive eigenline over F₃. -/
theorem negative_eigenvector_forces_fixed_vector :
    ∀ a b c d u v : ZMod 3,
      a * d - b * c = 2 →
      (u ≠ 0 ∨ v ≠ 0) →
      a * u + b * v = -u →
      c * u + d * v = -v →
      ∃ x y : ZMod 3,
        (x ≠ 0 ∨ y ≠ 0) ∧
        a * x + b * y = x ∧
        c * x + d * y = y := by
  decide

theorem determinant_two_trace_zero_has_fixed_vector :
    ∀ a b c d : ZMod 3,
      a * d - b * c = 2 →
      a + d = 0 →
      ∃ x y : ZMod 3,
        (x ≠ 0 ∨ y ≠ 0) ∧
        a * x + b * y = x ∧
        c * x + d * y = y := by
  intro a b c d
  fin_cases a <;> fin_cases b <;> fin_cases c <;> fin_cases d <;> decide

theorem determinant_one_without_fixed_line_has_zero_trace :
    ∀ a b c d : ZMod 3,
      a * d - b * c = 1 →
      (∀ line : Fin 4, image a b c d line ≠ line) →
      a + d = 0 := by
  decide

/-- A fixed-point-free projective action in determinant class two is a
    four-cycle. Its matrix trace is one of the two nonzero field elements. -/
theorem determinant_two_without_fixed_line_has_nonzero_trace :
    ∀ a b c d : ZMod 3,
      a * d - b * c = 2 →
      (∀ line : Fin 4, image a b c d line ≠ line) →
      a + d ≠ 0 ∧ fixedCount a b c d 2 = 0 := by
  decide

end Cryptopals.SEAThreeProjective
