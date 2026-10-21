import SEAElkiesKernelSeriesExtraction
import Mathlib.Tactic

set_option autoImplicit false

/-! Clear the pole of a polynomial evaluated at a `z⁻²`-normalized
source abscissa. This gives the finite support bound needed to multiply
the bounded source differential by the genuine kernel derivative. -/
namespace Cryptopals.SEAElkiesZPolynomialPoleClear

open SEAElkiesKernelSeriesExtraction

noncomputable def normalizedZPolynomialSeries
    {F : Type*} [Field F] (P : Polynomial F) (e : ℕ)
    (B : PowerSeries F) : PowerSeries F :=
  ∑ k ∈ Finset.range (e + 1),
    PowerSeries.C (P.coeff (e - k)) * (PowerSeries.X ^ 2) ^ k *
      B ^ (e - k)

theorem normalized_z_polynomial_constant
    {F : Type*} [Field F] (P : Polynomial F) (e : ℕ)
    (B : PowerSeries F) :
    PowerSeries.constantCoeff (normalizedZPolynomialSeries P e B) =
      P.coeff e * (PowerSeries.constantCoeff B) ^ e := by
  simp only [normalizedZPolynomialSeries, map_sum, map_mul, map_pow,
    PowerSeries.constantCoeff_C, PowerSeries.constantCoeff_X,
    zero_pow (by decide : (2 : ℕ) ≠ 0)]
  rw [Finset.sum_range_succ']
  simp

theorem polynomial_pole_clear
    {F : Type*} [Field F] (P : Polynomial F) (e : ℕ)
    (degree : P.natDegree ≤ e) (B : PowerSeries F) :
    (HahnSeries.single 2 1 : LaurentSeries F) ^ e *
        Polynomial.aeval
          (HahnSeries.single (-2) 1 * (B : LaurentSeries F)) P =
      (normalizedZPolynomialSeries P e B : LaurentSeries F) := by
  let L : LaurentSeries F :=
    HahnSeries.single (-2) 1 * (B : LaurentSeries F)
  have hsum : Polynomial.aeval L P =
      ∑ k ∈ Finset.range (e + 1),
        ((PowerSeries.C (P.coeff (e - k)) : PowerSeries F) : LaurentSeries F) *
          L ^ (e - k) := by
    conv_lhs => rw [P.as_sum_range_C_mul_X_pow'
      (Nat.lt_succ_of_le degree)]
    simp only [map_sum, map_mul, Polynomial.aeval_C,
      Polynomial.aeval_X, map_pow]
    rw [← Finset.sum_range_reflect
      (fun i => algebraMap F (LaurentSeries F) (P.coeff i) * L ^ i)
      (e + 1)]
    apply Finset.sum_congr rfl
    intro k hk
    have cancel : e + 1 - 1 - k = e - k := by omega
    simp only [cancel, PowerSeries.coe_C,
      LaurentSeries.algebraMap_apply]
  have hcancel :
      (HahnSeries.single (2 : ℤ) (1 : F) : LaurentSeries F) *
        HahnSeries.single (-2) 1 = 1 := by
    rw [HahnSeries.single_mul_single]
    norm_num
  rw [show HahnSeries.single (-2 : ℤ) (1 : F) *
      (B : LaurentSeries F) = L from rfl, hsum]
  have h := normalized_polynomial_substitution_unit
    (R := LaurentSeries F)
    (fun k => ((PowerSeries.C (P.coeff (e - k)) : PowerSeries F) :
      LaurentSeries F)) e
    (HahnSeries.single 2 1) (HahnSeries.single (-2) 1)
    (B : LaurentSeries F) hcancel
  rw [h]
  simp only [normalizedZPolynomialSeries, map_sum, map_mul, map_pow,
    PowerSeries.coe_X]
  have ht : (HahnSeries.single (2 : ℤ) (1 : F) : LaurentSeries F) =
      (HahnSeries.single 1 1 : LaurentSeries F) ^ 2 := by
    simp [HahnSeries.single_pow]
  simp only [ht]

theorem pole_clear_times_divisible_residual
    {F : Type*} [Field F] (e : ℕ)
    (Q : LaurentSeries F) (S R : PowerSeries F)
    (pole : (HahnSeries.single 2 1 : LaurentSeries F) ^ e * Q =
      (S : LaurentSeries F))
    (divisible : (PowerSeries.X : PowerSeries F) ^ (2 * e + 3) ∣ R) :
    ∃ T : PowerSeries F,
      Q * (HahnSeries.single (-3) 1 * (R : LaurentSeries F)) =
        (T : LaurentSeries F) := by
  obtain ⟨V, hR⟩ := divisible
  have hmono :
      (HahnSeries.single (-3) (1 : F) : LaurentSeries F) *
          ((PowerSeries.X : PowerSeries F) ^ (2 * e + 3) :
            LaurentSeries F) =
        (HahnSeries.single 2 1 : LaurentSeries F) ^ e := by
    simp only [PowerSeries.coe_X, HahnSeries.single_pow,
      HahnSeries.single_mul_single, one_pow, mul_one, nsmul_eq_mul]
    have hidx : (-3 : ℤ) + ((2 * e + 3 : ℕ) : ℤ) = (e : ℤ) * 2 := by
      omega
    rw [hidx]
  refine ⟨S * V, ?_⟩
  calc
    Q * (HahnSeries.single (-3) 1 * (R : LaurentSeries F)) =
        Q * (HahnSeries.single (-3) 1 *
          (((PowerSeries.X : PowerSeries F) ^ (2 * e + 3) * V :
            PowerSeries F) : LaurentSeries F)) := by rw [hR]
    _ = Q * ((HahnSeries.single 2 1 : LaurentSeries F) ^ e *
          (V : LaurentSeries F)) := by
        rw [PowerSeries.coe_mul]
        calc
          Q * (HahnSeries.single (-3) 1 *
              (((PowerSeries.X ^ (2 * e + 3) : PowerSeries F) :
                LaurentSeries F) * (V : LaurentSeries F))) =
            Q * ((HahnSeries.single (-3) 1 *
              ((PowerSeries.X ^ (2 * e + 3) : PowerSeries F) :
                LaurentSeries F)) * (V : LaurentSeries F)) := by ring
          _ = _ := by
            simpa only [PowerSeries.coe_pow] using
              congrArg (fun z : LaurentSeries F =>
                Q * (z * (V : LaurentSeries F))) hmono
    _ = (S : LaurentSeries F) * (V : LaurentSeries F) := by
      calc
        Q * ((HahnSeries.single 2 1 : LaurentSeries F) ^ e *
            (V : LaurentSeries F)) =
          ((HahnSeries.single 2 1 : LaurentSeries F) ^ e * Q) *
            (V : LaurentSeries F) := by ring
        _ = _ := by rw [pole]
    _ = ((S * V : PowerSeries F) : LaurentSeries F) := by
      rw [PowerSeries.coe_mul]

end Cryptopals.SEAElkiesZPolynomialPoleClear
