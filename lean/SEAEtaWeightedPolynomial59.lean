import SEAEtaPolynomialNewtonLoop59
import SEAEtaFiniteNewtonLoop
import Mathlib.Algebra.Polynomial.Homogenize

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Homogenization records the pole weight of a polynomial in j.  Its
evaluation at (q*j,q) explains exactly the carry shifts in the default
weighted-series Newton loop, over an arbitrary coefficient field. -/
namespace Cryptopals.SEAEtaWeightedPolynomial59

open Polynomial SEAEtaFormalLaurent SEAEtaPowerStreams SEAEtaPhase
open SEAEtaJTriangular SEAEtaPolynomialNewtonLoop59

variable {R : Type*} [CommRing R]

noncomputable def encode (unit : ℕ → R) (p : R[X]) (w : ℕ) : PowerSeries R :=
  MvPolynomial.eval₂Hom PowerSeries.C ![formalPower unit, PowerSeries.X] (p.homogenize w)

noncomputable def descending (p : R[X]) (w k : ℕ) : R :=
  if k ≤ w then p.coeff (w-k) else 0

theorem encode_expansion (unit : ℕ → R) (p : R[X]) (w : ℕ) :
    encode unit p w = ∑ k ∈ Finset.range (w+1),
      PowerSeries.C (p.coeff (w-k)) * formalPower unit ^ (w-k) * PowerSeries.X ^ k := by
  unfold encode Polynomial.homogenize
  rw [map_sum, Finset.Nat.sum_antidiagonal_eq_sum_range_succ_mk]
  rw [← Finset.sum_range_reflect]
  apply Finset.sum_congr rfl
  intro k member
  have within : k ≤ w := by have := Finset.mem_range.mp member; omega
  simp [MvPolynomial.eval₂Hom_monomial, Finsupp.prod_fintype,
    Fin.prod_univ_two, Nat.sub_sub_self within, mul_assoc]

theorem encode_coefficient (unit : ℕ → R) (p : R[X]) (w n : ℕ) :
    PowerSeries.coeff n (encode unit p w) =
      normalizedPolynomialCell unit (descending p w) w n := by
  rw [encode_expansion, map_sum]
  simp only [PowerSeries.coeff_mul_X_pow', PowerSeries.coeff_C_mul,
    ← power_stream_coefficient]
  unfold normalizedPolynomialCell
  by_cases before : n ≤ w
  · rw [← Finset.sum_subset (Finset.range_mono (show n+1 ≤ w+1 by omega))
      (f := fun k => if k ≤ n then p.coeff (w-k) * powerStream unit (w-k) (n-k) else 0)]
    · apply Finset.sum_congr rfl
      intro k member
      have kn : k ≤ n := by have := Finset.mem_range.mp member; omega
      simp [descending, kn, kn.trans before]
    · intro k _ outside
      have kn : ¬ k ≤ n := by simp only [Finset.mem_range, not_lt] at outside; omega
      simp [kn]
  · rw [← Finset.sum_subset (Finset.range_mono (show w+1 ≤ n+1 by omega))
      (f := fun k => descending p w k * powerStream unit (w-k) (n-k))]
    · apply Finset.sum_congr rfl
      intro k member
      have kw : k ≤ w := by have := Finset.mem_range.mp member; omega
      simp [descending, kw, show k ≤ n by omega]
    · intro k _ outside
      have kw : ¬ k ≤ w := by simp only [Finset.mem_range, not_lt] at outside; omega
      simp [descending, kw]

theorem homogenize_reweight (p : R[X]) (w k : ℕ) (degree : p.natDegree ≤ w) :
    p.homogenize (w+k) = p.homogenize w * MvPolynomial.X 1 ^ k := by
  apply Polynomial.homogenize_eq_of_isHomogeneous
  · exact (Polynomial.isHomogeneous_homogenize p).mul
      (MvPolynomial.isHomogeneous_X_pow 1 k)
  · simp [degree]

theorem encode_reweight (unit : ℕ → R) (p : R[X]) (w k : ℕ)
    (degree : p.natDegree ≤ w) :
    encode unit p (w+k) = encode unit p w * PowerSeries.X ^ k := by
  simp only [encode, homogenize_reweight p w k degree, map_mul, map_pow,
    MvPolynomial.eval₂Hom_X', Matrix.cons_val_one, Matrix.cons_val_zero]

theorem encode_product (unit : ℕ → R) (p q : R[X]) (u v w : ℕ)
    (leftDegree : p.natDegree ≤ u) (rightDegree : q.natDegree ≤ v)
    (weights : u+v ≤ w) :
    encode unit (p*q) w =
      (encode unit p u * encode unit q v) * PowerSeries.X ^ (w-u-v) := by
  have weightEq : w = (u+v)+(w-u-v) := by omega
  rw [weightEq, encode_reweight unit (p*q) (u+v) (w-u-v)
    (natDegree_mul_le.trans (Nat.add_le_add leftDegree rightDegree))]
  have h : encode unit (p*q) (u+v) = encode unit p u * encode unit q v := by
    simp only [encode, Polynomial.homogenize_mul p q leftDegree rightDegree, map_mul]
  rw [h]
  congr 2
  omega

theorem encode_product_coefficient (unit : ℕ → R) (p q : R[X]) (u v w n : ℕ)
    (leftDegree : p.natDegree ≤ u) (rightDegree : q.natDegree ≤ v)
    (weights : u+v ≤ w) :
    PowerSeries.coeff n (encode unit (p*q) w) =
      if w-u-v ≤ n then convolutionCoefficient
        (fun k => PowerSeries.coeff k (encode unit p u))
        (fun k => PowerSeries.coeff k (encode unit q v)) (n-(w-u-v)) else 0 := by
  rw [encode_product unit p q u v w leftDegree rightDegree weights,
    PowerSeries.coeff_mul_X_pow']
  split_ifs with inside
  · rw [PowerSeries.coeff_mul, Finset.Nat.sum_antidiagonal_eq_sum_range_succ_mk]
    rfl
  · rfl

theorem encode_one_zero (unit : ℕ → R) : encode unit (1 : R[X]) 0 = 1 := by
  simp [encode]

theorem encode_neg (unit : ℕ → R) (p : R[X]) (w : ℕ) :
    encode unit (-p) w = -encode unit p w := by simp [encode]

theorem encode_sum {A : Type*} (unit : ℕ → R) (s : Finset A) (p : A → R[X]) (w : ℕ) :
    encode unit (∑ a ∈ s, p a) w = ∑ a ∈ s, encode unit (p a) w := by
  simp [encode, Polynomial.homogenize_finsetSum]

theorem encode_constant_mul (unit : ℕ → R) (p : R[X]) (c : R) (w : ℕ) :
    encode unit (Polynomial.C c * p) w = PowerSeries.C c * encode unit p w := by
  simp [encode]

section Field

variable {F : Type*} [Field F]

theorem encoded_newton_step (unit : ℕ → F) (sums : ℕ → F[X])
    (weights : ℕ → ℕ) (i n : ℕ) :
    PowerSeries.coeff n (encode unit (polynomialRecover sums (i+1)) (weights (i+1))) =
      -(∑ j : Fin (i+1), PowerSeries.coeff n
        (encode unit (polynomialRecover sums j * sums (i+1-j)) (weights (i+1)))) /
          ((i+1 : ℕ) : F) := by
  rw [polynomialRecover, mul_comm _ (Polynomial.C _), encode_constant_mul,
    encode_neg, encode_sum]
  simp only [PowerSeries.coeff_C_mul, map_neg, map_sum, div_eq_mul_inv]
  ring

/-- Every cell of the weighted Newton recurrence is the homogenization of
the ordinary polynomial Newton recurrence.  Superadditivity supplies the
precise nonnegative carry; no bound on a runtime sample is used. -/
theorem weighted_recover_eq_polynomial (unit : ℕ → F) (sums : ℕ → F[X])
    (weights : ℕ → ℕ) (zeroWeight : weights 0 = 0)
    (sourceDegree : ∀ i, (sums i).natDegree ≤ weights i)
    (weightAdd : ∀ i j, j ≤ i → weights j + weights (i-j) ≤ weights i)
    (i n : ℕ) :
    SEAEtaWeightedNewtonSpecialization.recover
        (fun a k => PowerSeries.coeff k (encode unit (sums a) (weights a))) weights i n =
      PowerSeries.coeff n (encode unit (polynomialRecover sums i) (weights i)) := by
  induction i using Nat.strong_induction_on generalizing n with
  | h i earlier =>
    cases i with
    | zero => simp [SEAEtaWeightedNewtonSpecialization.recover, polynomialRecover,
        zeroWeight, encode_one_zero, PowerSeries.coeff_one]
    | succ i =>
      rw [SEAEtaWeightedNewtonSpecialization.recover, encoded_newton_step]
      congr 2
      apply Finset.sum_congr rfl
      intro j _
      rw [encode_product_coefficient unit _ _ (weights j) (weights (i+1-j))
        (weights (i+1)) n
        (polynomial_recover_degree weights sums sourceDegree weightAdd j)
        (sourceDegree _) (weightAdd (i+1) j j.isLt.le)]
      dsimp only
      split_ifs with inside
      · unfold convolutionCoefficient
        apply Finset.sum_congr rfl
        intro k _
        rw [earlier j j.isLt k]
      · rfl

end Field

end Cryptopals.SEAEtaWeightedPolynomial59
