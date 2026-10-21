import SEAElkiesRawFormalEquation

set_option autoImplicit false

/-! On a short Weierstrass curve TauCeti's raw formal `w(s)` is odd.
This isolates its even unit part before the still-required change from
`s=-x/y` to the invariant parameter. -/
namespace Cryptopals.SEAElkiesRawFormalParity

open SEAElkiesRawFormalEquation WeierstrassCurve

theorem short_formal_w_odd
    {F : Type*} [Field F] (a b : F) :
    PowerSeries.rescale (-1 : F) (shortFormalCurve a b).formalW =
      -(shortFormalCurve a b).formalW := by
  let W := shortFormalCurve a b
  let w := W.formalW
  let T := PowerSeries.rescaleAlgHom (-1 : F)
  have tEval (f : PowerSeries F) : T f = PowerSeries.rescale (-1 : F) f := by
    exact congrArg (fun h : PowerSeries F →+* PowerSeries F => h f)
      (PowerSeries.coe_rescaleAlgHom (-1 : F))
  have tX : T (PowerSeries.X : PowerSeries F) = -PowerSeries.X := by
    rw [tEval]
    exact PowerSeries.rescale_neg_one_X
  have tC (c : F) : T (PowerSeries.C c) = PowerSeries.C c := by
    rw [PowerSeries.C_eq_algebraMap]
    exact T.commutes c
  have hw := short_formal_w_equation a b
  dsimp only at hw
  have mapped := congrArg T hw
  simp only [map_add, map_mul, map_pow, tX, tC] at mapped
  let v := -(T w)
  have h0 : PowerSeries.constantCoeff v = 0 := by
    dsimp only [v]
    rw [tEval]
    rw [map_neg, ← PowerSeries.coeff_zero_eq_constantCoeff_apply,
      PowerSeries.coeff_rescale]
    simp only [pow_zero, one_mul, neg_eq_zero]
    simpa only [w, PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      W.constantCoeff_formalW
  have hv : v = W.wEquationRHS PowerSeries.X v := by
    have shortRhs (q u : PowerSeries F) :
        W.wEquationRHS q u = q ^ 3 + PowerSeries.C a * q * u ^ 2 +
          PowerSeries.C b * u ^ 3 := by
      simp [W, shortFormalCurve, WeierstrassCurve.wEquationRHS_def]
    rw [shortRhs]
    calc
      v = -((-(PowerSeries.X : PowerSeries F)) ^ 3 +
          PowerSeries.C a * (-PowerSeries.X) * (T w) ^ 2 +
          PowerSeries.C b * (T w) ^ 3) := congrArg Neg.neg mapped
      _ = _ := by dsimp [v]; ring
  have same := W.eq_formalW_of_wEquation v h0 hv
  dsimp only [v] at same
  rw [tEval] at same
  exact neg_eq_iff_eq_neg.mp same

theorem short_formal_u_even
    {F : Type*} [Field F] (a b : F) :
    PowerSeries.rescale (-1 : F) (shortFormalCurve a b).formalU =
      (shortFormalCurve a b).formalU := by
  let W := shortFormalCurve a b
  let U := W.formalU
  have odd := short_formal_w_odd a b
  rw [W.formalW_eq_X_pow_mul_formalU] at odd
  rw [map_mul, map_pow, PowerSeries.rescale_neg_one_X] at odd
  have shifted : (PowerSeries.X ^ 3 : PowerSeries F) *
      PowerSeries.rescale (-1 : F) U = PowerSeries.X ^ 3 * U := by
    calc
      _ = -((-PowerSeries.X) ^ 3 * PowerSeries.rescale (-1 : F) U) := by ring
      _ = _ := by rw [odd]; ring
  exact PowerSeries.X_pow_mul_injective shifted

/-- In characteristic other than two, the raw local unit has only even
coefficients. This is a parity fact about the actual formal group expansion,
not yet the invariant-parameter expansion used by the host. -/
theorem short_formal_u_odd_coefficient_zero
    {F : Type*} [Field F] (a b : F) (n : ℕ)
    (h2 : (2 : F) ≠ 0) (hn : Odd n) :
    PowerSeries.coeff n (shortFormalCurve a b).formalU = 0 := by
  have heven := congrArg (PowerSeries.coeff n) (short_formal_u_even a b)
  rw [PowerSeries.coeff_rescale, hn.neg_one_pow] at heven
  have hzero : (2 : F) * PowerSeries.coeff n (shortFormalCurve a b).formalU = 0 := by
    rw [show (2 : F) * PowerSeries.coeff n (shortFormalCurve a b).formalU =
        PowerSeries.coeff n (shortFormalCurve a b).formalU -
          (-1 : F) * PowerSeries.coeff n (shortFormalCurve a b).formalU by ring]
    rw [heven, sub_self]
  exact (mul_eq_zero.mp hzero).resolve_left h2

end Cryptopals.SEAElkiesRawFormalParity
