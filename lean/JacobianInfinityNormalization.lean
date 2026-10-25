import JacobianReductionModes

set_option autoImplicit false

/-! Exact infinity normalization in the C# binary-prefix wrapper. These
coordinate equalities need canonical input widths and odd characteristic,
but no input curve-membership or successful-result premise. -/
namespace Cryptopals.JacobianInfinityNormalization

open IntegerJacobianArithmetic AffineCanonicalCoordinates

def canonicalInfinity (point : Point) : Point := if point.z = 0 then infinity 1 else point

def Normal (point : Point) : Prop := point.z = 0 → point = infinity 1

theorem canonical_zero (point : Point) (zero : point.z = 0) : canonicalInfinity point = infinity 1 := by
  simp only [canonicalInfinity, zero, ↓reduceIte]

theorem canonical_finite (point : Point) (finite : point.z ≠ 0) : canonicalInfinity point = point := by
  simp only [canonicalInfinity, finite, ↓reduceIte]

theorem canonical_normal (point : Point) : Normal (canonicalInfinity point) := by
  by_cases zero : point.z = 0
  · rw [canonical_zero point zero]
    intro _; rfl
  · intro impossible
    rw [canonical_finite point zero] at impossible
    exact False.elim (zero impossible)

theorem normal_fixed (point : Point) (normal : Normal point) : canonicalInfinity point = point := by
  by_cases zero : point.z = 0
  · rw [canonical_zero point zero, normal zero]
  · exact canonical_finite point zero

variable (p : Nat) [Fact (Nat.Prime p)]

theorem normalized_nonzero (value : Int) (nonzero : (value : ZMod p) ≠ 0) : normalize p value ≠ 0 := by
  intro zero
  have equation := IntegerBatchInverse.normalize_field p value
  rw [zero, Nat.cast_zero] at equation
  exact nonzero equation.symm

theorem double_z_nonzero (a : Int) (infinityY : Nat) (mode : Bool) (point : Point)
    (twoNonzero : (2 : ZMod p) ≠ 0) (valid : Canonical p point)
    (finite : point.z ≠ 0) (nonvertical : point.y ≠ 0) :
    (doubleCoordinates p a infinityY mode point).z ≠ 0 := by
  have yNonzero := (IntegerBatchInverse.canonical_zero p point.y valid.2.1).not.2 nonvertical
  have zNonzero := (IntegerBatchInverse.canonical_zero p point.z valid.2.2).not.2 finite
  have condition : ¬ (point.z = 0 ∨ point.y = 0) := not_or_intro finite nonvertical
  rw [doubleCoordinates, ite_eq_right condition]
  change normalize p (2 * (point.y : Int) * point.z) ≠ 0
  apply normalized_nonzero
  simp only [Int.cast_mul, Int.cast_ofNat, Int.cast_natCast]
  exact mul_ne_zero (mul_ne_zero twoNonzero yNonzero) zNonzero

theorem add_z_nonzero (a : Int) (infinityY : Nat) (mode : Bool) (point : Point) (x y : Nat)
    (valid : Canonical p point) (finite : point.z ≠ 0) (distinct : (mixedValues p point x y).1 ≠ 0) :
    (addFixed p a infinityY mode point (some (x, y))).z ≠ 0 := by
  have hNonzero := (IntegerBatchInverse.canonical_zero p _ (mixed_values_canonical p point x y).1).not.2 distinct
  have zNonzero := (IntegerBatchInverse.canonical_zero p point.z valid.2.2).not.2 finite
  rw [addFixed, ite_eq_right finite]
  dsimp only
  rw [ite_eq_right distinct]
  change normalize p ((point.z : Int) * (mixedValues p point x y).1) ≠ 0
  apply normalized_nonzero
  simp only [Int.cast_mul, Int.cast_natCast]
  exact mul_ne_zero zNonzero hNonzero

theorem double_normal (a : Int) (mode : Bool) (point : Point)
    (twoNonzero : (2 : ZMod p) ≠ 0) (valid : Canonical p point) :
    Normal (doubleCoordinates p a 1 mode point) := by
  by_cases special : point.z = 0 ∨ point.y = 0
  · simp only [doubleCoordinates, special, ↓reduceIte]
    intro _; rfl
  · intro impossible
    exact False.elim (double_z_nonzero p a 1 mode point twoNonzero valid
      (fun zero => special (Or.inl zero)) (fun zero => special (Or.inr zero)) impossible)

theorem double_exact (a : Int) (mode : Bool) (point : Point)
    (twoNonzero : (2 : ZMod p) ≠ 0) (valid : Canonical p point) :
    canonicalInfinity (doubleCoordinates p a 0 mode point) = doubleCoordinates p a 1 mode point := by
  by_cases special : point.z = 0 ∨ point.y = 0
  · simp [doubleCoordinates, special, canonicalInfinity, infinity]
  · have same : doubleCoordinates p a 0 mode point = doubleCoordinates p a 1 mode point := by
      simp only [doubleCoordinates, special, ↓reduceIte]
    rw [same]
    exact normal_fixed _ (double_normal p a mode point twoNonzero valid)

theorem add_normal (a : Int) (mode : Bool) (point : Point) (base : Option (Nat × Nat))
    (twoNonzero : (2 : ZMod p) ≠ 0) (valid : Canonical p point) (normal : Normal point) :
    Normal (addFixed p a 1 mode point base) := by
  cases base with
  | none => exact normal
  | some pair =>
      rcases pair with ⟨x, y⟩
      by_cases zero : point.z = 0
      · intro impossible
        simp only [addFixed, zero, ↓reduceIte] at impossible
        exact False.elim (Nat.one_ne_zero impossible)
      · by_cases sameX : (mixedValues p point x y).1 = 0
        · by_cases sameY : (mixedValues p point x y).2 = 0
          · simpa only [addFixed, zero, sameX, sameY, ↓reduceIte] using double_normal p a mode point twoNonzero valid
          · simp only [addFixed, zero, sameX, sameY, ↓reduceIte]
            intro _; rfl
        · intro impossible
          exact False.elim (add_z_nonzero p a 1 mode point x y valid zero sameX impossible)

theorem add_exact (a : Int) (mode : Bool) (point : Point) (base : Option (Nat × Nat))
    (twoNonzero : (2 : ZMod p) ≠ 0) (valid : Canonical p point) (normal : Normal point) :
    canonicalInfinity (addFixed p a 0 mode point base) = addFixed p a 1 mode point base := by
  cases base with
  | none => exact normal_fixed point normal
  | some pair =>
      rcases pair with ⟨x, y⟩
      by_cases zero : point.z = 0
      · simp [addFixed, zero, canonicalInfinity]
      · by_cases sameX : (mixedValues p point x y).1 = 0
        · by_cases sameY : (mixedValues p point x y).2 = 0
          · simpa only [addFixed, zero, sameX, sameY, ↓reduceIte] using double_exact p a mode point twoNonzero valid
          · simp [addFixed, zero, sameX, sameY, canonicalInfinity, infinity]
        · have same : addFixed p a 0 mode point (some (x, y)) = addFixed p a 1 mode point (some (x, y)) := by
            simp only [addFixed, zero, sameX, ↓reduceIte]
          rw [same]
          exact normal_fixed _ (add_normal p a mode point _ twoNonzero valid normal)

end Cryptopals.JacobianInfinityNormalization
