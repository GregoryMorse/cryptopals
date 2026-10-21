import Mathlib.LinearAlgebra.Matrix.NonsingularInverse
import Mathlib.Tactic

/-! The general companion-matrix reduction used by the Atkin candidate scan.
It replaces a primitive-generator search in a quadratic extension. Similarity
preserves every scalar-power test, including the minimal projective order.
This is linear algebra, not the still-required modular-fiber/Frobenius bridge.
-/
namespace Cryptopals.SEAAtkinCompanion

open Matrix

def matrix {F : Type*} [Zero F] (a b c d : F) : Matrix (Fin 2) (Fin 2) F :=
  !![a, b; c, d]

def companion {F : Type*} [Ring F] (trace determinant : F) : Matrix (Fin 2) (Fin 2) F :=
  !![0, -determinant; 1, trace]

def cyclicBasis {F : Type*} [Zero F] [One F] (a c : F) : Matrix (Fin 2) (Fin 2) F :=
  !![1, a; 0, c]

theorem companion_intertwines {F : Type*} [CommRing F] (a b c d : F) :
    matrix a b c d * cyclicBasis a c =
      cyclicBasis a c * companion (a + d) (a*d-b*c) := by
  ext i j
  fin_cases i <;> fin_cases j <;>
    simp [matrix, cyclicBasis, companion, Matrix.mul_apply, Fin.sum_univ_two] <;> ring

theorem cyclic_basis_unit {F : Type*} [Field F] (a b c d : F)
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c))) :
    IsUnit (cyclicBasis a c) := by
  have nonzero : c ≠ 0 := by
    intro zero
    apply nonsquare
    refine ⟨a-d, ?_⟩
    rw [zero]
    ring
  apply (Matrix.isUnit_iff_isUnit_det _).mpr
  simpa [cyclicBasis, Matrix.det_fin_two] using isUnit_iff_ne_zero.mpr nonzero

theorem scalar_power_transport {F : Type*} [CommRing F]
    (A B C : Matrix (Fin 2) (Fin 2) F)
    (unit : IsUnit C) (intertwines : A*C = C*B) (n : Nat) (scalar : F) :
    A^n = scalar • 1 ↔ B^n = scalar • 1 := by
  have powers : ∀ k : Nat, A^k*C = C*B^k := by
    intro k
    induction k with
    | zero => simp
    | succ k ih =>
      calc
        A^(k+1)*C = A^k*(A*C) := by rw [pow_succ, mul_assoc]
        _ = A^k*(C*B) := by rw [intertwines]
        _ = (A^k*C)*B := by rw [mul_assoc]
        _ = (C*B^k)*B := by rw [ih]
        _ = C*B^(k+1) := by rw [pow_succ, mul_assoc]
  constructor
  · intro equal
    apply unit.mul_left_cancel
    rw [← powers n, equal]
    simp
  · intro equal
    apply unit.mul_right_cancel
    rw [powers n, equal]
    simp

def HasProjectiveOrder {F : Type*} [CommRing F]
    (A : Matrix (Fin 2) (Fin 2) F) (n : Nat) : Prop :=
  0 < n ∧ (∃ scalar : F, scalar ≠ 0 ∧ A^n = scalar • 1) ∧
    ∀ k : Nat, 0 < k → k < n → ¬ ∃ scalar : F, scalar ≠ 0 ∧ A^k = scalar • 1

theorem companion_projective_order {F : Type*} [Field F] (a b c d : F)
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c))) (n : Nat) :
    HasProjectiveOrder (matrix a b c d) n ↔
      HasProjectiveOrder (companion (a+d) (a*d-b*c)) n := by
  have transported := scalar_power_transport (matrix a b c d)
    (companion (a+d) (a*d-b*c)) (cyclicBasis a c)
    (cyclic_basis_unit a b c d nonsquare) (companion_intertwines a b c d)
  simp only [HasProjectiveOrder, transported]

end Cryptopals.SEAAtkinCompanion
