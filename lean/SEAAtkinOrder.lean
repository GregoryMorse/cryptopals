import SEAAtkinCompanion
import Mathlib.LinearAlgebra.Matrix.GeneralLinearGroup.Projective
import Mathlib.GroupTheory.OrderOfElement

/-! The exact prime-divisor test used by the Atkin trace enumeration.
This proves the test over the projective general linear group, not just
for the finite auxiliary primes used by the published examples.
-/
namespace Cryptopals.SEAAtkinOrder

open Matrix SEAAtkinCompanion

theorem projective_power_eq_one {F : Type*} [Field F]
    (g : GL (Fin 2) F) (n : Nat) :
    (ProjGenLinGroup.mk g)^n = 1 ↔
      ∃ scalar : F, scalar ≠ 0 ∧ (g : Matrix (Fin 2) (Fin 2) F)^n = scalar • 1 := by
  rw [← map_pow, ProjGenLinGroup.mk_eq_one, GeneralLinearGroup.center_eq_range_scalar]
  constructor
  · rintro ⟨u, equal⟩
    refine ⟨u, Units.ne_zero _, ?_⟩
    have cast := congrArg (fun h : GL (Fin 2) F => (h : Matrix (Fin 2) (Fin 2) F)) equal
    change Matrix.scalar (Fin 2) (u : F) = (g : Matrix (Fin 2) (Fin 2) F)^n at cast
    rw [Matrix.scalar_apply, ← Matrix.smul_one_eq_diagonal] at cast
    exact cast.symm
  · rintro ⟨scalar, nonzero, equal⟩
    refine ⟨Units.mk0 scalar nonzero, Units.ext ?_⟩
    change Matrix.scalar (Fin 2) scalar = (g : Matrix (Fin 2) (Fin 2) F)^n
    rw [Matrix.scalar_apply, ← Matrix.smul_one_eq_diagonal]
    exact equal.symm

theorem projective_order_eq_orderOf {F : Type*} [Field F]
    (g : GL (Fin 2) F) (n : Nat) (positive : 0 < n) :
    HasProjectiveOrder (g : Matrix (Fin 2) (Fin 2) F) n ↔
      orderOf (ProjGenLinGroup.mk g) = n := by
  rw [orderOf_eq_iff positive]
  constructor
  · rintro ⟨_, power, minimal⟩
    refine ⟨(projective_power_eq_one g n).mpr power, ?_⟩
    intro k smaller nonzero equal
    exact minimal k nonzero smaller ((projective_power_eq_one g k).mp equal)
  · rintro ⟨power, minimal⟩
    refine ⟨positive, (projective_power_eq_one g n).mp power, ?_⟩
    intro k nonzero smaller scalar
    exact minimal k smaller nonzero ((projective_power_eq_one g k).mpr scalar)

def PrimeDivisorTest {F : Type*} [CommRing F]
    (A : Matrix (Fin 2) (Fin 2) F) (n : Nat) : Prop :=
  (∃ scalar : F, scalar ≠ 0 ∧ A^n = scalar • 1) ∧
    ∀ q : Nat, Nat.Prime q → q ∣ n →
      ¬ ∃ scalar : F, scalar ≠ 0 ∧ A^(n/q) = scalar • 1

theorem prime_divisor_test_exact {F : Type*} [Field F]
    (g : GL (Fin 2) F) (n : Nat) (positive : 0 < n) :
    PrimeDivisorTest (g : Matrix (Fin 2) (Fin 2) F) n ↔
      HasProjectiveOrder (g : Matrix (Fin 2) (Fin 2) F) n := by
  rw [projective_order_eq_orderOf g n positive]
  constructor
  · rintro ⟨power, proper⟩
    apply orderOf_eq_of_pow_and_pow_div_prime positive
    · exact (projective_power_eq_one g n).mpr power
    · intro q prime divides equal
      exact proper q prime divides ((projective_power_eq_one g (n/q)).mp equal)
  · intro order
    refine ⟨?_, ?_⟩
    · apply (projective_power_eq_one g n).mp
      rw [← order]
      exact pow_orderOf_eq_one _
    · intro q prime divides scalar
      have smaller : n/q < n := Nat.div_lt_self positive prime.one_lt
      have nonzero : n/q ≠ 0 := by
        have : 0 < n/q := Nat.div_pos (Nat.le_of_dvd positive divides) prime.pos
        omega
      apply pow_ne_one_of_lt_orderOf (x := ProjGenLinGroup.mk g) nonzero
        (by rw [order]; exact smaller)
      exact (projective_power_eq_one g (n/q)).mpr scalar

theorem companion_test_complete {F : Type*} [Field F]
    (a b c d : F) (n : Nat) (positive : 0 < n)
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)))
    (determinant : a*d-b*c ≠ 0)
    (order : HasProjectiveOrder (matrix a b c d) n) :
    PrimeDivisorTest (companion (a+d) (a*d-b*c)) n := by
  let g := GeneralLinearGroup.mkOfDetNeZero (companion (a+d) (a*d-b*c))
    (by simpa [companion, Matrix.det_fin_two] using determinant)
  apply (prime_divisor_test_exact g n positive).mpr
  exact (companion_projective_order a b c d nonsquare n).mp order

end Cryptopals.SEAAtkinOrder
