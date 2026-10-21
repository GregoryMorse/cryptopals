import SEAEtaPhase
import Mathlib.RingTheory.LaurentSeries

/-! Bridge the eta generator's low-first convolution and pole weights to
Mathlib's actual formal power and Laurent series. This does not assume the
analytic eta transformation or the global modular relation. -/

namespace Cryptopals.SEAEtaFormalLaurent

open Cryptopals.SEAEtaPhase

variable {R : Type*} [CommSemiring R]

def formalPower (coefficients : Nat → R) : PowerSeries R :=
  PowerSeries.mk coefficients

noncomputable def formalLaurent (weight : Nat) (coefficients : Nat → R) : LaurentSeries R :=
  HahnSeries.single (-(weight : Int)) 1 * (formalPower coefficients : LaurentSeries R)

theorem power_product_coefficient (left right : Nat → R) (n : Nat) :
    PowerSeries.coeff n (formalPower left * formalPower right) =
      convolutionCoefficient left right n := by
  rw [PowerSeries.coeff_mul]
  simp only [formalPower, PowerSeries.coeff_mk]
  rw [Finset.Nat.sum_antidiagonal_eq_sum_range_succ_mk]
  rfl

theorem formal_laurent_product (leftWeight rightWeight : Nat)
    (left right : Nat → R) :
    formalLaurent leftWeight left * formalLaurent rightWeight right =
      HahnSeries.single (-(leftWeight : Int) - (rightWeight : Int)) 1 *
        ((formalPower left * formalPower right : PowerSeries R) : LaurentSeries R) := by
  unfold formalLaurent
  calc
    _ = (HahnSeries.single (-(leftWeight : Int)) (1 : R) *
          HahnSeries.single (-(rightWeight : Int)) (1 : R)) *
        ((formalPower left : LaurentSeries R) *
          (formalPower right : LaurentSeries R)) := by ring
    _ = _ := by
      rw [HahnSeries.single_mul_single, one_mul]
      rw [← PowerSeries.coe_mul]
      congr 1

/-- The hand-written weighted convolution is the coefficient of the
product in the actual formal Laurent-series ring. -/
theorem formal_laurent_product_coefficient (leftWeight rightWeight : Nat)
    (left right : Nat → R) (exponent : Int) :
    (formalLaurent leftWeight left * formalLaurent rightWeight right).coeff exponent =
      laurentProductCoefficient leftWeight rightWeight left right exponent := by
  rw [formal_laurent_product, HahnSeries.coeff_single_mul]
  simp only [one_mul]
  have shifted :
      exponent - (-(leftWeight : Int) - (rightWeight : Int)) =
        exponent + (leftWeight : Int) + (rightWeight : Int) := by ring
  rw [shifted, PowerSeries.coeff_coe]
  unfold laurentProductCoefficient
  by_cases nonnegative :
      0 ≤ exponent + (leftWeight : Int) + (rightWeight : Int)
  · have notNegative :
        ¬ exponent + (leftWeight : Int) + (rightWeight : Int) < 0 := by omega
    rw [ite_eq_right notNegative, ite_eq_left nonnegative]
    have index :
        (exponent + (leftWeight : Int) + (rightWeight : Int)).natAbs =
          (exponent + (leftWeight : Int) + (rightWeight : Int)).toNat := by omega
    rw [index, power_product_coefficient]
  · have negative :
        exponent + (leftWeight : Int) + (rightWeight : Int) < 0 := by omega
    rw [ite_eq_left negative, ite_eq_right nonnegative]

/-- The whole Newton inner sum, interpreted inside Mathlib's Laurent-series
ring rather than as a custom coefficient expression. -/
noncomputable def formalLaurentNewtonTotal (ell v i n : Nat)
    (sums coefficients : Nat → Nat → R) : R :=
  ∑ j ∈ Finset.range i,
    let k := j+1
    (formalLaurent (k*v/ell) (sums k) *
      formalLaurent ((i-k)*v/ell) (coefficients (i-k))).coeff
        ((n : Int)-((i*v/ell : Nat) : Int))

theorem host_newton_total_eq_formal_laurent
    (ell v i precision n : Nat) (sums coefficients : Nat → Nat → R)
    (positive : 0 < ell) (inside : n < precision) :
    hostNewtonTotal ell v i precision n sums coefficients =
      formalLaurentNewtonTotal ell v i n sums coefficients := by
  rw [host_newton_total_eq_laurent ell v i precision n sums coefficients
    positive inside]
  unfold laurentNewtonTotal formalLaurentNewtonTotal
  apply Finset.sum_congr rfl
  intro j _
  dsimp
  exact (formal_laurent_product_coefficient
    ((j+1)*v/ell) ((i-(j+1))*v/ell)
    (sums (j+1)) (coefficients (i-(j+1)))
    ((n : Int)-((i*v/ell : Nat) : Int))).symm

end Cryptopals.SEAEtaFormalLaurent
