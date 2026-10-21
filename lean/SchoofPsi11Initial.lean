import SchoofPsi11GroupLaw

/-! The universal eleventh-division cross-product identity. -/
namespace Cryptopals.SchoofPsi11Initial

open Cryptopals.SchoofTorsionRing
open Polynomial

theorem classical_psi11_five_six_cross
    {K : Type*} [CommRing K] (a b : K) :
    (shortCurve a b).Φ (5 : ℤ) *
        (shortCurve a b).ΨSq (6 : ℤ) -
      (shortCurve a b).Φ (6 : ℤ) *
        (shortCurve a b).ΨSq (5 : ℤ) =
      (shortCurve a b).preΨ (11 : ℤ) := by
  let W := shortCurve a b
  have recurrence := shortCurve_prePsi_odd_host a b 5
  have eleven : W.preΨ (11 : ℤ) =
      W.preΨ (7 : ℤ) * W.preΨ (5 : ℤ) ^ 3 -
        W.preΨ₄ * W.preΨ (6 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      WeierstrassCurve.preΨ_four,
      show ¬Even (5 : ℤ) by decide,
      ↓reduceIte, _root_.mul_one, _root_.one_mul,
      shortCurve_psi2Squared] using recurrence
  rw [eleven]
  simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
    Int.reduceAdd, Int.reduceSub,
    WeierstrassCurve.preΨ_four,
    show ¬Even (5 : ℤ) by decide,
    show Even (6 : ℤ) by decide,
    ↓reduceIte, _root_.mul_one]
  ring

theorem classical_psi11_root_iff_five_six_x
    {K : Type*} [Field K] (a b x : K)
    (fifthDenominator :
      ((shortCurve a b).ΨSq (5 : ℤ)).eval x ≠ 0)
    (sixthDenominator :
      ((shortCurve a b).ΨSq (6 : ℤ)).eval x ≠ 0) :
    ((shortCurve a b).preΨ (11 : ℤ)).eval x = 0 ↔
      ((shortCurve a b).Φ (5 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (5 : ℤ)).eval x =
        ((shortCurve a b).Φ (6 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (6 : ℤ)).eval x := by
  rw [div_eq_div_iff fifthDenominator sixthDenominator]
  have cross := congrArg (fun f : Polynomial K => f.eval x)
    (classical_psi11_five_six_cross a b)
  simp only [Polynomial.eval_sub, Polynomial.eval_mul] at cross ⊢
  rw [← cross, sub_eq_zero]

theorem psi11_root_five_six_denominators
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((shortCurve a b).preΨ (11 : ℤ)).eval x = 0) :
    ((shortCurve a b).ΨSq (5 : ℤ)).eval x ≠ 0 ∧
      ((shortCurve a b).ΨSq (6 : ℤ)).eval x ≠ 0 := by
  obtain ⟨_, dNonzero, fiveNonzero, sixNonzero⟩ :=
    Cryptopals.SchoofPsi11Exceptional.psi11_root_denominators_nonzero
      a b x y onCurve twoNonzero root
  constructor
  · simpa only [WeierstrassCurve.ΨSq,
      show ¬Even (5 : ℤ) by decide,
      ↓reduceIte, Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_one, _root_.mul_one] using
      pow_ne_zero 2 fiveNonzero
  · simpa only [WeierstrassCurve.ΨSq,
      show Even (6 : ℤ) by decide,
      ↓reduceIte, Polynomial.eval_mul, Polynomial.eval_pow] using
      mul_ne_zero (pow_ne_zero 2 sixNonzero) dNonzero

theorem psi11_root_equal_five_six_formulas
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((shortCurve a b).preΨ (11 : ℤ)).eval x = 0) :
    ((shortCurve a b).Φ (5 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (5 : ℤ)).eval x =
      ((shortCurve a b).Φ (6 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (6 : ℤ)).eval x := by
  obtain ⟨five, six⟩ := psi11_root_five_six_denominators
    a b x y onCurve twoNonzero root
  exact (classical_psi11_root_iff_five_six_x a b x five six).mp root

theorem psi11_root_fifth_point_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((shortCurve a b).preΨ (11 : ℤ)).eval x = 0) :
    5 • (WeierstrassCurve.Affine.Point.some x y onCurve) ≠ 0 := by
  intro fifthZero
  have fiveRoot :=
    Cryptopals.SchoofPsi5GroupLaw.five_torsion_implies_psi5_root
      a b x y onCurve twoNonzero fifthZero
  exact (Cryptopals.SchoofPsi11Exceptional.psi11_root_psi5_nonzero
    a b x y onCurve twoNonzero root) fiveRoot

/-- The exact remaining group-law interface: once the fifth and sixth
    coordinate formulas are matched to real scalar multiples, a Ψ₁₁ root
    kills the point. The denominator premises are discharged separately
    for genuine Ψ₁₁ roots above. -/
theorem psi11_root_implies_eleven_torsion_of_coordinate_formulas
    {K : Type*} [Field K] [DecidableEq K]
    (a b x : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (point : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point)
    (nonzero : point ≠ 0)
    (fiveNonzero : 5 • point ≠ 0)
    (sixNonzero : 6 • point ≠ 0)
    (fifthDenominator : ((shortCurve a b).ΨSq (5 : ℤ)).eval x ≠ 0)
    (sixthDenominator : ((shortCurve a b).ΨSq (6 : ℤ)).eval x ≠ 0)
    (fifthX : Cryptopals.SchoofTorsionFibers.xCoord a b
        (5 • point) =
      ((shortCurve a b).Φ (5 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (5 : ℤ)).eval x)
    (sixthX : Cryptopals.SchoofTorsionFibers.xCoord a b
        (6 • point) =
      ((shortCurve a b).Φ (6 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (6 : ℤ)).eval x)
    (root : ((shortCurve a b).preΨ (11 : ℤ)).eval x = 0) :
    11 • point = 0 := by
  have sameFractions :=
    (classical_psi11_root_iff_five_six_x a b x
      fifthDenominator sixthDenominator).mp root
  have sameX : Cryptopals.SchoofTorsionFibers.xCoord a b
      (5 • point) =
      Cryptopals.SchoofTorsionFibers.xCoord a b (6 • point) := by
    rw [fifthX, sixthX]
    exact sameFractions
  simpa using
    (Cryptopals.SchoofConsecutiveTorsion.consecutive_same_x_implies_odd_torsion
      a b 5 point nonzero fiveNonzero sixNonzero sameX)

end Cryptopals.SchoofPsi11Initial
