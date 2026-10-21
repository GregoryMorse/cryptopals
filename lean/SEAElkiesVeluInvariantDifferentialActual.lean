import SEAElkiesVeluInvariantDifferential
import SEAElkiesVeluYPair

set_option autoImplicit false

/-! The actual normalized Vélu coordinates preserve the invariant
differential of a short Weierstrass curve. This is an identity in the
curve's function field, not a symbolic substitution in a proposed target. -/
namespace Cryptopals.SEAElkiesVeluInvariantDifferentialActual

open SEAElkiesVeluInvariantDifferential SEAElkiesVeluPair
open SEAElkiesVeluYPair SEAElkiesCyclicKernel QuadraticTwistCount
open WeierstrassCurve WeierstrassCurve.Affine

-- The local cyclic `Fintype` is needed by both Vélu coordinates.
set_option linter.style.haveILetI false in
theorem short_velu_invariant_differential
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄K).toAffine.Point) (d : ℕ)
    (order : addOrderOf point = 2 * d + 1) :
    let W := shortCurve a b
    letI := cyclicFintype point d order
    shortInvariantDerivation a b
      (veluX W (AddSubgroup.zmultiples point)) =
        2 * veluY W (AddSubgroup.zmultiples point) := by
  dsimp only
  let W := shortCurve a b
  let A := algebraMap K W.FunctionField
  let D := shortInvariantDerivation a b
  let u : Fin d → K := fun i => Point.xCoord (halfPoint point d i)
  haveI : Fintype (AddSubgroup.zmultiples point) :=
    cyclicFintype point d order
  have hx := short_velu_x_rational_kernel_sum a b point d order
  have hy := short_velu_y_rational_kernel_sum a b point d order
  dsimp only at hx hy
  have hpair (i : Fin d) :
      D (2 * (3 * (A (u i)) ^ 2 + A a) / (W.genericX - A (u i)) +
        4 * ((A (u i)) ^ 3 + A a * A (u i) + A b) /
          (W.genericX - A (u i)) ^ 2) =
        2 * (W.genericY *
          (-(2 * (3 * (A (u i)) ^ 2 + A a) /
            (W.genericX - A (u i)) ^ 2) -
            8 * ((A (u i)) ^ 3 + A a * A (u i) + A b) /
              (W.genericX - A (u i)) ^ 3)) := by
    have hu : D (A (u i)) = 0 := D.map_algebraMap (u i)
    have hcoeff := paired_coefficients_constant D a b (u i)
    have hA : D (2 * (3 * (A (u i)) ^ 2 + A a)) = 0 := hcoeff.1
    have hB : D (4 * ((A (u i)) ^ 3 + A a * A (u i) + A b)) = 0 := hcoeff.2
    have h := rational_pair_differential D W.genericX W.genericY
      (A (u i))
      (2 * (3 * (A (u i)) ^ 2 + A a))
      (4 * ((A (u i)) ^ 3 + A a * A (u i) + A b))
      hu hA hB (shortInvariantDerivation_X a b)
      (genericX_ne_algebraMap W (u i))
    calc
      _ = -(2 * W.genericY *
            (2 * (3 * (A (u i)) ^ 2 + A a))) /
            (W.genericX - A (u i)) ^ 2 -
          (4 * W.genericY *
            (4 * ((A (u i)) ^ 3 + A a * A (u i) + A b))) /
            (W.genericX - A (u i)) ^ 3 := h
      _ = _ := by ring
  calc
    D (veluX W (AddSubgroup.zmultiples point)) =
        D (W.genericX + ∑ i : Fin d,
          (2 * (3 * (A (u i)) ^ 2 + A a) /
            (W.genericX - A (u i)) +
            4 * ((A (u i)) ^ 3 + A a * A (u i) + A b) /
              (W.genericX - A (u i)) ^ 2)) := congrArg D hx
    _ = 2 * (W.genericY + ∑ i : Fin d,
        W.genericY *
          (-(2 * (3 * (A (u i)) ^ 2 + A a) /
            (W.genericX - A (u i)) ^ 2) -
            8 * ((A (u i)) ^ 3 + A a * A (u i) + A b) /
              (W.genericX - A (u i)) ^ 3)) := by
          rw [D.map_add, map_sum, shortInvariantDerivation_X]
          simp_rw [hpair]
          rw [mul_add, Finset.mul_sum]
    _ = 2 * veluY W (AddSubgroup.zmultiples point) := by rw [hy]

end Cryptopals.SEAElkiesVeluInvariantDifferentialActual
