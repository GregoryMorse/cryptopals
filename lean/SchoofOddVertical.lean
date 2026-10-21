import SchoofPsi5Initial
import QuadraticTwistCount
import Mathlib.FieldTheory.IsAlgClosed.Basic

/-! Every odd division polynomial at a vertical short-curve point.
One Ward-recurrence induction covers all auxiliary indices, rather than
adding a new exceptional-point certificate at each prime. -/
namespace Cryptopals.SchoofOddVertical

open Polynomial
open Cryptopals.SchoofTorsionRing (cubic shortCurve_prePsi_odd_host shortCurve_psi2Squared)

variable {R : Type*} [CommRing R]

private noncomputable abbrev v (a b x : R) (m : Nat) : R :=
  ((SchoofTorsionRing.shortCurve a b).preΨ ((2 * m + 1 : Nat) : Int)).eval x

private theorem psi3_vertical (a b x : R) (curve : x ^ 3 + a * x + b = 0) :
    ((SchoofTorsionRing.shortCurve a b).Ψ₃).eval x = -(3 * x ^ 2 + a) ^ 2 := by
  have zero : ((SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x = 0 := by
    rw [shortCurve_psi2Squared]
    simp [cubic, curve]
  have relation := congrArg (fun poly : Polynomial R => poly.eval x)
    (SchoofPsi5Initial.classical_psi3_tangent_relation a b)
  simpa [zero] using relation

private theorem even_recursion (a b x : R) (curve : x ^ 3 + a * x + b = 0) (k : Nat) :
    v a b x (2 * (k + 1)) = -(v a b x k) * (v a b x (k + 1)) ^ 3 := by
  let m : Int := 2 * ((k : Int) + 1)
  have even : Even m := ⟨(k : Int) + 1, by dsimp [m]; ring⟩
  have targetIndex : 2 * m + 1 = ((2 * (2 * (k + 1)) + 1 : Nat) : Int) := by
    dsimp [m]
  have lowerIndex : m - 1 = ((2 * k + 1 : Nat) : Int) := by dsimp [m]; ring
  have upperIndex : m + 1 = ((2 * (k + 1) + 1 : Nat) : Int) := by dsimp [m]
  have zero : (4 * cubic a b).eval x = 0 := by simp [cubic, curve]
  have step := congrArg (fun poly : Polynomial R => poly.eval x) (shortCurve_prePsi_odd_host a b m)
  simp only [ite_eq_left even, Polynomial.eval_sub, Polynomial.eval_mul, Polynomial.eval_pow,
    zero, zero_pow (by decide : 2 ≠ 0), mul_zero, mul_one, zero_sub] at step
  rw [targetIndex, lowerIndex, upperIndex] at step
  simpa only [v, neg_mul] using step

private theorem odd_recursion (a b x : R) (curve : x ^ 3 + a * x + b = 0) (k : Nat) :
    v a b x (2 * k + 1) = v a b x (k + 1) * (v a b x k) ^ 3 := by
  let m : Int := 2 * (k : Int) + 1
  have odd : ¬ Even m := by
    rintro ⟨j, equation⟩
    dsimp [m] at equation
    omega
  have targetIndex : 2 * m + 1 = ((2 * (2 * k + 1) + 1 : Nat) : Int) := by
    dsimp [m]
  have upperIndex : m + 2 = ((2 * (k + 1) + 1 : Nat) : Int) := by dsimp [m]; ring
  have middleIndex : m = ((2 * k + 1 : Nat) : Int) := by dsimp [m]
  have zero : (4 * cubic a b).eval x = 0 := by simp [cubic, curve]
  have step := congrArg (fun poly : Polynomial R => poly.eval x) (shortCurve_prePsi_odd_host a b m)
  simp only [ite_eq_right odd, Polynomial.eval_sub, Polynomial.eval_mul, Polynomial.eval_pow,
    zero, zero_pow (by decide : 2 ≠ 0), mul_zero, mul_one, sub_zero] at step
  rw [targetIndex, upperIndex, middleIndex] at step
  exact step

private theorem even_sign (k : Nat) :
    -((-1 : R) ^ k) * ((-1 : R) ^ (k + 1)) ^ 3 = (-1 : R) ^ (2 * (k + 1)) := by
  have square : ((-1 : R) ^ k) ^ 2 = 1 := by rw [pow_right_comm]; simp
  have right : (-1 : R) ^ (2 * (k + 1)) = 1 := by rw [pow_mul]; simp
  rw [right, pow_succ]
  calc
    _ = (((-1 : R) ^ k) ^ 2) ^ 2 := by ring
    _ = 1 := by rw [square]; simp

private theorem odd_sign (k : Nat) :
    (-1 : R) ^ (k + 1) * ((-1 : R) ^ k) ^ 3 = (-1 : R) ^ (2 * k + 1) := by
  have square : ((-1 : R) ^ k) ^ 2 = 1 := by rw [pow_right_comm]; simp
  have right : (-1 : R) ^ (2 * k + 1) = -1 := by rw [pow_succ, pow_mul]; simp
  rw [right, pow_succ]
  calc
    _ = -((((-1 : R) ^ k) ^ 2) ^ 2) := by ring
    _ = -1 := by rw [square]; simp

theorem odd_prePsi_at_vertical (a b x : R) (curve : x ^ 3 + a * x + b = 0) (m : Nat) :
    ((SchoofTorsionRing.shortCurve a b).preΨ ((2 * m + 1 : Nat) : Int)).eval x =
      (-1 : R) ^ m * (3 * x ^ 2 + a) ^ (m * (m + 1)) := by
  change v a b x m = _
  induction m using Nat.strong_induction_on with
  | h m ih =>
    by_cases zero : m = 0
    · subst m
      simp [v, WeierstrassCurve.preΨ_one]
    by_cases one : m = 1
    · subst m
      simpa only [v, Nat.reduceMul, Nat.reduceAdd, Nat.cast_ofNat,
        WeierstrassCurve.preΨ_three, pow_one, one_mul, neg_one_mul] using psi3_vertical a b x curve
    rcases Nat.even_or_odd m with even | odd
    · obtain ⟨j, equation⟩ := even
      cases j with
      | zero => omega
      | succ k =>
        have form : m = 2 * (k + 1) := by omega
        rw [form, even_recursion a b x curve, ih k (by omega), ih (k + 1) (by omega)]
        have exponent : k * (k + 1) + ((k + 1) * ((k + 1) + 1)) * 3 =
            (2 * (k + 1)) * (2 * (k + 1) + 1) := by ring
        calc
          _ = (-((-1 : R) ^ k) * ((-1 : R) ^ (k + 1)) ^ 3) *
              (3 * x ^ 2 + a) ^ (k * (k + 1) + ((k + 1) * ((k + 1) + 1)) * 3) := by
            conv_rhs =>
              arg 2
              rw [pow_add]
              arg 2
              rw [pow_mul]
            rw [mul_pow]
            ring
          _ = _ := by rw [even_sign, exponent]
    · obtain ⟨k, equation⟩ := odd
      have form : m = 2 * k + 1 := by omega
      have positive : 0 < k := by omega
      rw [form, odd_recursion a b x curve, ih (k + 1) (by omega), ih k (by omega)]
      have exponent : (k + 1) * ((k + 1) + 1) + (k * (k + 1)) * 3 =
          (2 * k + 1) * (2 * k + 1 + 1) := by ring
      calc
        _ = ((-1 : R) ^ (k + 1) * ((-1 : R) ^ k) ^ 3) *
            (3 * x ^ 2 + a) ^ ((k + 1) * ((k + 1) + 1) + (k * (k + 1)) * 3) := by
          conv_rhs =>
            arg 2
            rw [pow_add]
            arg 2
            rw [pow_mul]
          rw [mul_pow]
          ring
        _ = _ := by rw [odd_sign, exponent]

theorem odd_root_nonvertical {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (QuadraticTwistCount.shortCurve a b).Nonsingular x y) (m : Nat)
    (root : ((SchoofTorsionRing.shortCurve a b).preΨ ((2 * m + 1 : Nat) : Int)).eval x = 0) :
    y ≠ 0 := by
  intro zero
  subst y
  have curve : x ^ 3 + a * x + b = 0 := by
    have equation := onCurve.1
    rw [(QuadraticTwistCount.shortCurve a b).equation_iff] at equation
    simpa [QuadraticTwistCount.shortCurve] using equation.symm
  have nonsingular := ((QuadraticTwistCount.shortCurve a b).nonsingular_iff' x 0).mp onCurve
  have tangent : 3 * x ^ 2 + a ≠ 0 := by
    have nonzero : -a + -(3 * x ^ 2) ≠ 0 := by simpa [QuadraticTwistCount.shortCurve] using nonsingular.2
    intro vanished
    apply nonzero
    linear_combination -vanished
  rw [odd_prePsi_at_vertical a b x curve] at root
  exact mul_ne_zero (pow_ne_zero m (neg_ne_zero.mpr one_ne_zero))
    (pow_ne_zero _ tangent) root

theorem odd_division_cubic_coprime {F K : Type*} [Field F] [Field K] [DecidableEq K]
    [IsAlgClosed K] [Algebra F K] (a b : F)
    [(QuadraticTwistCount.shortCurve (algebraMap F K a) (algebraMap F K b)).IsElliptic] (m : Nat) :
    IsCoprime ((SchoofTorsionRing.shortCurve a b).preΨ ((2 * m + 1 : Nat) : Int)) (cubic a b) := by
  apply (Polynomial.isCoprime_iff_aeval_ne_zero_of_isAlgClosed F K _ _).mpr
  intro x
  let hom := algebraMap F K
  by_cases root : aeval x ((SchoofTorsionRing.shortCurve a b).preΨ ((2 * m + 1 : Nat) : Int)) = 0
  · right
    intro cubicRoot
    have curve : x ^ 3 + hom a * x + hom b = 0 := by simpa [cubic, hom] using cubicRoot
    have onCurve : (QuadraticTwistCount.shortCurve (hom a) (hom b)).Nonsingular x 0 := by
      apply (QuadraticTwistCount.shortCurve (hom a) (hom b)).equation_iff_nonsingular.mp
      rw [(QuadraticTwistCount.shortCurve (hom a) (hom b)).equation_iff]
      simpa [QuadraticTwistCount.shortCurve] using curve.symm
    have curveMap : (SchoofTorsionRing.shortCurve a b).map hom =
        SchoofTorsionRing.shortCurve (hom a) (hom b) := by
      ext <;> simp [SchoofTorsionRing.shortCurve]
    have polynomialMap : ((SchoofTorsionRing.shortCurve a b).preΨ ((2 * m + 1 : Nat) : Int)).map hom =
        (SchoofTorsionRing.shortCurve (hom a) (hom b)).preΨ ((2 * m + 1 : Nat) : Int) := by
      rw [← WeierstrassCurve.map_preΨ, curveMap]
    have rootOver : ((SchoofTorsionRing.shortCurve (hom a) (hom b)).preΨ
        ((2 * m + 1 : Nat) : Int)).eval x = 0 := by
      rw [← polynomialMap, Polynomial.eval_map]
      exact root
    exact (odd_root_nonvertical (hom a) (hom b) x 0 onCurve m rootOver) rfl
  · exact Or.inl root

theorem odd_cubic_bezout {F K : Type*} [Field F] [Field K] [DecidableEq K]
    [IsAlgClosed K] [Algebra F K] (a b : F)
    [(QuadraticTwistCount.shortCurve (algebraMap F K a) (algebraMap F K b)).IsElliptic] (m : Nat) :
    ∃ inverse quotient : Polynomial F, cubic a b * inverse =
      (SchoofTorsionRing.shortCurve a b).preΨ ((2 * m + 1 : Nat) : Int) * quotient + 1 := by
  obtain ⟨inverse, other, equation⟩ := (odd_division_cubic_coprime (K := K) a b m).symm
  refine ⟨inverse, -other, ?_⟩
  linear_combination equation

theorem integer_cubic (p : Nat) (a b : Int) :
    SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p [b, a, 0, 1]) =
      cubic (a : ZMod p) (b : ZMod p) := by
  simp [SchoofIntBridge.castCoefficients, SchoofTorsionRing.fromCoefficients_cons,
    SchoofTorsionRing.fromCoefficients_empty, cubic]
  ring

end Cryptopals.SchoofOddVertical
