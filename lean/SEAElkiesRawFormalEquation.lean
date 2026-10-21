import TauCeti.AlgebraicGeometry.EllipticCurve.FormalGroup.WExpansion
import Mathlib.Tactic

set_option autoImplicit false

/-! The actual TauCeti expansion at the short Weierstrass curve's
standard local parameter `s=-x/y`. This is deliberately distinct from
the invariant parameter used by the host's `wp` Laurent series. -/
namespace Cryptopals.SEAElkiesRawFormalEquation

open WeierstrassCurve

def shortFormalCurve {F : Type*} [Field F] (a b : F) : WeierstrassCurve F :=
  ⟨0, 0, 0, a, b⟩

theorem short_formal_w_equation
    {F : Type*} [Field F] (a b : F) :
    let W := shortFormalCurve a b
    W.formalW = PowerSeries.X ^ 3 +
      PowerSeries.C a * PowerSeries.X * W.formalW ^ 2 +
      PowerSeries.C b * W.formalW ^ 3 := by
  simpa [shortFormalCurve, WeierstrassCurve.wEquationRHS_def] using
    (shortFormalCurve a b).formalW_wEquation

/-- The unit part of TauCeti's raw `s=-x/y` expansion satisfies a
fully normalized equation. In particular, the raw x-coordinate is
`s⁻²/u(s)`, which still needs reparameterization to the invariant `wp`. -/
theorem short_formal_u_equation
    {F : Type*} [Field F] (a b : F) :
    let W := shortFormalCurve a b
    W.formalU = 1 + PowerSeries.C a * PowerSeries.X ^ 4 * W.formalU ^ 2 +
      PowerSeries.C b * PowerSeries.X ^ 6 * W.formalU ^ 3 := by
  let W := shortFormalCurve a b
  let U := W.formalU
  have hw := short_formal_w_equation a b
  dsimp only at hw
  rw [W.formalW_eq_X_pow_mul_formalU] at hw
  have factored : (PowerSeries.X ^ 3 : PowerSeries F) * U =
      PowerSeries.X ^ 3 *
        (1 + PowerSeries.C a * PowerSeries.X ^ 4 * U ^ 2 +
          PowerSeries.C b * PowerSeries.X ^ 6 * U ^ 3) := by
    calc
      _ = PowerSeries.X ^ 3 +
          PowerSeries.C a * PowerSeries.X *
            (PowerSeries.X ^ 3 * U) ^ 2 +
          PowerSeries.C b * (PowerSeries.X ^ 3 * U) ^ 3 := hw
      _ = _ := by ring
  exact PowerSeries.X_pow_mul_injective factored

end Cryptopals.SEAElkiesRawFormalEquation
