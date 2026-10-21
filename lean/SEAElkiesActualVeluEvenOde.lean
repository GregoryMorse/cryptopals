import SEAElkiesActualVeluResidualOrder
import SEAElkiesActualVeluShort
import SEAElkiesQuotientOdeFromResidual

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The actual cyclic quotient's normalized abscissa obeys the host's
even short-Weierstrass ODE throughout its retained finite prefix. -/
namespace Cryptopals.SEAElkiesActualVeluEvenOde

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift
open SEAElkiesActualVeluResidualOrder
open SEAElkiesActualVeluNormalizedUnits SEAElkiesActualVeluShort
open SEAElkiesActualZDifferentialPrefix
open SEAElkiesQuotientOdeFromResidual SEAElkiesEvenOde
open SEAElkiesEvenParameter SEAElkiesActualWpUnit
open SEAVeluPairLocalExpansion WeierstrassCurve.Affine

theorem actual_velu_even_ode_prefix
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let Q := normalizedVeluX a b U roots
    ∀ m ≤ d,
      PowerSeries.coeff m ((evenOdeDerivative Q) ^ 2) =
        PowerSeries.coeff m
          (Q ^ 3 + PowerSeries.C W.a₄ * PowerSeries.X ^ 2 * Q +
            PowerSeries.C W.a₆ * PowerSeries.X ^ 3) := by
  letI := cyclicFintype point d order
  let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
  let φ := sourceFunctionFieldLift p d (by omega) a b
  let vx := veluX (shortCurve a b) (AddSubgroup.zmultiples point)
  let vy := veluY (shortCurve a b) (AddSubgroup.zmultiples point)
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let roots := (Finset.univ.toList : List (Fin d)).map
    fun i => Point.xCoord (halfPoint point d i)
  let Q := normalizedVeluX a b U roots
  obtain ⟨A, B, hAeq, hBeq, _, _, hx, hy⟩ :=
    actual_velu_normalized_units p d (by omega) a b point order
  obtain ⟨A', B', hAeq', hBeq', _, _, _, heq'⟩ :=
    actual_velu_normalized_equation p d (by omega) a b point order
  have hA' : A' = A := hAeq'.trans hAeq.symm
  have hB' : B' = B := hBeq'.trans hBeq.symm
  rw [hA', hB'] at heq'
  obtain ⟨h1, h2, h3⟩ :=
    actual_velu_curve_is_short p d (by omega) a b point order
  have hcurve : B ^ 2 = A ^ 3 +
      PowerSeries.C W.a₄ * (PowerSeries.X ^ 4 * A) +
        PowerSeries.C W.a₆ * PowerSeries.X ^ 6 := by
    simp only [h1, h2, h3, map_zero, zero_mul, sub_zero,
      add_zero, mul_one] at heq'
    simpa only using heq'
  have hmon2 :
      (HahnSeries.single (-2) (1 : ZMod p) : LaurentSeries (ZMod p)) *
        HahnSeries.single 2 1 = 1 := by
    simp [HahnSeries.single_mul_single]
  have hmon3 :
      (HahnSeries.single (-3) (1 : ZMod p) : LaurentSeries (ZMod p)) *
        HahnSeries.single 3 1 = 1 := by
    simp [HahnSeries.single_mul_single]
  have hx' : φ vx = HahnSeries.single (-2) 1 *
      (A : LaurentSeries (ZMod p)) := by
    calc
      φ vx = (HahnSeries.single (-2) 1 * HahnSeries.single 2 1) * φ vx := by
        rw [hmon2, one_mul]
      _ = HahnSeries.single (-2) 1 *
            (HahnSeries.single 2 1 * φ vx) := by ring
      _ = _ := by rw [hx]
  have hy' : φ vy = -(HahnSeries.single (-3) 1 *
      (B : LaurentSeries (ZMod p))) := by
    calc
      φ vy = (HahnSeries.single (-3) 1 * HahnSeries.single 3 1) * φ vy := by
        rw [hmon3, one_mul]
      _ = HahnSeries.single (-3) 1 *
            (HahnSeries.single 3 1 * φ vy) := by ring
      _ = _ := by rw [hy]; ring
  have hres : ∀ n < 2 * d + 1,
      PowerSeries.coeff n
        (PowerSeries.X * PowerSeries.derivative A - 2 * A + 2 * B) = 0 := by
    intro n within
    have h := actual_velu_residual_prefix_zero
      p d degree bound a b point order n within
    dsimp only at h
    change (LaurentSeries.derivative (ZMod p) (φ vx) -
      2 * φ vy).coeff ((n : ℤ) - 3) = 0 at h
    rw [hx', hy', normalized_residual,
      HahnSeries.coeff_single_mul, PowerSeries.coeff_coe] at h
    have hidx : (n : ℤ) - 3 - (-3) = n := by omega
    rw [hidx] at h
    simpa using h
  have ht : A = evenSubstitution Q := by
    simpa only [Q, U, roots] using hAeq
  rw [ht] at hcurve hres
  have h2nonzero : (2 : ZMod p) ≠ 0 := by
    intro hz
    have dvd : p ∣ 2 := (ZMod.natCast_eq_zero_iff 2 p).mp hz
    have le : p ≤ 2 := Nat.le_of_dvd (by decide) dvd
    omega
  dsimp only
  intro m within
  exact even_ode_prefix_of_curve_and_residual Q B W.a₄ W.a₆
    h2nonzero (2 * d + 1) (by simpa only [mul_assoc] using hcurve)
    hres m (by omega)

end Cryptopals.SEAElkiesActualVeluEvenOde
