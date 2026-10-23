import SEAEtaClearedPowerSums59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Newton's identities descend to the actual integral norm and filtered
power sums. The resulting identity lives over PowerSeries Int, before any
division is performed by the source. -/
namespace Cryptopals.SEAEtaClearedNewton59

open SEAEtaNewton SEAEtaIntegralNorm59 SEAEtaIntegerNormalization59 SEAEtaClearedPowerSums59

noncomputable def normSeries (ell weight : Nat) (positive : 0<ell) (unit : Nat → Int)
    (scale : Int) (reciprocal : PowerSeries Int) (i : Nat) : PowerSeries Int :=
  (fullNorm ell weight unit (exceptionalCleared ell weight positive scale reciprocal)).coeff (ell+1-i)

noncomputable def recoverySeries (ell weight : Nat) (positive : 0<ell) (unit : Nat → Int)
    (scale : Int) (reciprocal : PowerSeries Int) (i : Nat) : PowerSeries Int :=
  normalizedSeries ell (weight*i) (normSeries ell weight positive unit scale reciprocal i)

noncomputable def clearedPowerSum (ell weight : Nat) (positive : 0<ell) (unit : Nat → Int)
    (scale : Int) (reciprocal : PowerSeries Int) (i : Nat) : PowerSeries Int :=
  (PowerSeries.expand ell (Nat.ne_of_gt positive) (normalizedPowerSum ell weight unit scale reciprocal i))*
    PowerSeries.X^((weight*i)%ell)

theorem norm_series_expansion {F : Type*} [Field F] [CharZero F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (scale : Int) (reciprocal : PowerSeries Int) (i : Nat) (within : i≤ell+1) :
    normSeries ell weight positive unit scale reciprocal i =
      (PowerSeries.expand ell (Nat.ne_of_gt positive) (recoverySeries ell weight positive unit scale reciprocal i))*
        PowerSeries.X^((weight*i)%ell) :=
  entire_integer_norm_normalized zeta ell weight positive primitive unit scale reciprocal i within

theorem integral_cleared_newton {F : Type*} [Field F] [CharZero F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (scale : Int) (reciprocal : PowerSeries Int) (i : Nat) (within : i≤ell+1) :
    (i : PowerSeries Int)*normSeries ell weight positive unit scale reciprocal i =
      -(∑ j ∈ Finset.range i, normSeries ell weight positive unit scale reciprocal j *
        clearedPowerSum ell weight positive unit scale reciprocal (i-j)) := by
  classical
  let f := PowerSeries.map (Int.castRingHom F)
  let roots := clearedRoots zeta ell weight unit (exceptionalCleared ell weight positive scale reciprocal)
  have coefficients (j : Nat) (bound : j≤ell+1) :
      f (normSeries ell weight positive unit scale reciprocal j)=normCoeff roots j :=
    every_norm_coefficient_integral zeta ell weight positive primitive unit _ j bound
  have powers (k : Nat) : f (clearedPowerSum ell weight positive unit scale reciprocal k)=powerSum roots k := by
    dsimp only [f,clearedPowerSum]
    rw [map_mul,PowerSeries.map_expand,map_pow,PowerSeries.map_X]
    exact (full_power_sum_normalized zeta ell weight positive primitive unit scale reciprocal k).symm
  apply PowerSeries.map_injective (Int.castRingHom F) Int.cast_injective
  change f _=f _
  calc
    _=(i : PowerSeries F)*normCoeff roots i := by rw [map_mul,map_natCast,coefficients i within]
    _=-(∑ j ∈ Finset.range i, normCoeff roots j*powerSum roots (i-j)) := newton_recurrence roots i
    _=_ := by
      rw [map_neg,map_sum]
      congr 1
      apply Finset.sum_congr rfl
      intro j member
      have bound : j≤ell+1 := by have := Finset.mem_range.mp member; omega
      rw [map_mul,coefficients j bound,powers]

theorem norm_series_zero {F : Type*} [Field F] [CharZero F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (scale : Int) (reciprocal : PowerSeries Int) :
    normSeries ell weight positive unit scale reciprocal 0=1 := by
  apply PowerSeries.map_injective (Int.castRingHom F) Int.cast_injective
  have result := every_norm_coefficient_integral zeta ell weight positive primitive unit
    (exceptionalCleared ell weight positive scale reciprocal) 0 (by omega)
  simpa only [normSeries,Nat.sub_zero,normCoeff,pow_zero,MvPolynomial.esymm_zero,map_one,mul_one] using result

theorem recovery_series_zero {F : Type*} [Field F] [CharZero F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (scale : Int) (reciprocal : PowerSeries Int) :
    recoverySeries ell weight positive unit scale reciprocal 0=1 := by
  rw [recoverySeries,norm_series_zero zeta ell weight positive primitive unit scale reciprocal]
  ext n
  simp [normalizedSeries,Nat.ne_of_gt positive]

end Cryptopals.SEAEtaClearedNewton59
