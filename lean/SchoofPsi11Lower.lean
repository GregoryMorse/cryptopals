import SchoofPsi11Initial

/-! Lower division-polynomial factors stay nonzero at eleventh roots,
    allowing reuse of the proved third/fourth point-coordinate formulas. -/
namespace Cryptopals.SchoofPsi11Lower

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi7Initial
open Cryptopals.SchoofTorsionFibers
open Cryptopals.SchoofProjectiveGroup
open Polynomial

private theorem classical_psi6_identity
    {K : Type*} [CommRing K] (a b : K) :
    (shortCurve a b).preΨ (6 : ℤ) =
      (shortCurve a b).Ψ₃ *
        ((shortCurve a b).preΨ (5 : ℤ) -
          (shortCurve a b).preΨ₄ ^ 2) := by
  simpa only [Int.reduceMul, Int.reduceSub, Int.reduceAdd,
    WeierstrassCurve.preΨ_one, WeierstrassCurve.preΨ_two,
    WeierstrassCurve.preΨ_three, WeierstrassCurve.preΨ_four,
    one_pow, _root_.one_mul, _root_.mul_one] using
    (shortCurve_prePsi_even_host a b 3)

theorem psi11_root_psi3_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((shortCurve a b).preΨ (11 : ℤ)).eval x = 0) :
    ((shortCurve a b).Ψ₃).eval x ≠ 0 := by
  intro psi3Zero
  have sixNonzero :=
    Cryptopals.SchoofPsi11Exceptional.psi11_root_psi6_nonzero
      a b x y onCurve twoNonzero root
  have h := congrArg (fun f : Polynomial K => f.eval x)
    (classical_psi6_identity a b)
  simp only [Polynomial.eval_mul, Polynomial.eval_sub,
    Polynomial.eval_pow] at h
  rw [psi3Zero, zero_mul] at h
  exact sixNonzero h

theorem psi11_root_psi4_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((shortCurve a b).preΨ (11 : ℤ)).eval x = 0) :
    ((shortCurve a b).preΨ₄).eval x ≠ 0 := by
  let W := shortCurve a b
  have fiveNonzero :=
    Cryptopals.SchoofPsi11Exceptional.psi11_root_psi5_nonzero
      a b x y onCurve twoNonzero root
  have psi3Nonzero := psi11_root_psi3_nonzero
    a b x y onCurve twoNonzero root
  intro psi4Zero
  have h11 := congrArg (fun f : Polynomial K => f.eval x)
    (shortCurve_prePsi_odd_host a b 5)
  have productZero : (W.preΨ (7 : ℤ)).eval x *
      (W.preΨ (5 : ℤ)).eval x ^ 3 = 0 := by
    simp only [Int.reduceMul, Int.reduceSub, Int.reduceAdd,
      WeierstrassCurve.preΨ_four,
      show ¬Even (5 : ℤ) by decide,
      ↓reduceIte, Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_sub, _root_.mul_one] at h11
    rw [root, psi4Zero] at h11
    simpa [W] using h11.symm
  have sevenRoot : (W.preΨ (7 : ℤ)).eval x = 0 :=
    (mul_eq_zero.mp productZero).resolve_right
      (pow_ne_zero 3 fiveNonzero)
  have h7 := congrArg (fun f : Polynomial K => f.eval x)
    (classical_psi7_identity a b)
  simp only [Polynomial.eval_sub, Polynomial.eval_mul,
    Polynomial.eval_pow] at h7
  rw [sevenRoot, psi4Zero] at h7
  have productZero' : (W.preΨ (5 : ℤ)).eval x *
      (W.Ψ₃.eval x) ^ 3 = 0 := by
    simpa [W] using h7.symm
  exact (mul_ne_zero fiveNonzero
    (pow_ne_zero 3 psi3Nonzero)) productZero'

theorem psi11_root_triple_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((shortCurve a b).preΨ (11 : ℤ)).eval x = 0) :
    3 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 := by
  have yNonzero :=
    Cryptopals.SchoofPsi11Exceptional.psi11_root_nonvertical
      a b x y onCurve root
  have psi3Nonzero := psi11_root_psi3_nonzero
    a b x y onCurve twoNonzero root
  exact Cryptopals.SchoofPsi7GroupLaw.triple_nonzero_of_psi3_nonzero
    a b x y onCurve twoNonzero yNonzero psi3Nonzero

theorem psi11_root_double_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((shortCurve a b).preΨ (11 : ℤ)).eval x = 0) :
    2 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 := by
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have yNonzero :=
    Cryptopals.SchoofPsi11Exceptional.psi11_root_nonvertical
      a b x y onCurve root
  have twiceAffine : groupAffine a b (2 • P) =
      some (((3 * x ^ 2 + a) / (2 * y)) ^ 2 - 2 * x,
        (3 * x ^ 2 + a) / (2 * y) *
          (x - (((3 * x ^ 2 + a) / (2 * y)) ^ 2 - 2 * x)) - y) := by
    change groupAffine a b (P + P) = _
    exact group_double_nonvertical a b x y onCurve
      twoNonzero yNonzero
  intro zero
  rw [zero] at twiceAffine
  simp [groupAffine] at twiceAffine

theorem psi11_root_double_triple_x_distinct
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((shortCurve a b).preΨ (11 : ℤ)).eval x = 0) :
    xCoord a b (2 • WeierstrassCurve.Affine.Point.some x y onCurve) ≠
      xCoord a b (3 • WeierstrassCurve.Affine.Point.some x y onCurve) := by
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have doubleNonzero := psi11_root_double_nonzero
    a b x y onCurve twoNonzero root
  have tripleNonzero := psi11_root_triple_nonzero
    a b x y onCurve twoNonzero root
  have fifthNonzero :=
    Cryptopals.SchoofPsi11Initial.psi11_root_fifth_point_nonzero
      a b x y onCurve twoNonzero root
  intro same
  have fifthZero :=
    Cryptopals.SchoofConsecutiveTorsion.consecutive_same_x_implies_odd_torsion
      a b 2 P (WeierstrassCurve.Affine.Point.some_ne_zero onCurve)
      doubleNonzero tripleNonzero same
  exact fifthNonzero (by simpa using fifthZero)

theorem psi11_root_quadruple_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((shortCurve a b).preΨ (11 : ℤ)).eval x = 0) :
    4 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 := by
  have yNonzero :=
    Cryptopals.SchoofPsi11Exceptional.psi11_root_nonvertical
      a b x y onCurve root
  have psi4Nonzero := psi11_root_psi4_nonzero
    a b x y onCurve twoNonzero root
  exact Cryptopals.SchoofPsi7GroupLaw.quadruple_nonzero_of_psi4_nonzero
    a b x y onCurve twoNonzero yNonzero psi4Nonzero

theorem psi11_root_lower_coordinate_formulas
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((shortCurve a b).preΨ (11 : ℤ)).eval x = 0) :
    xCoord a b (3 • WeierstrassCurve.Affine.Point.some x y onCurve) =
        ((shortCurve a b).Φ (3 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (3 : ℤ)).eval x ∧
      xCoord a b (4 • WeierstrassCurve.Affine.Point.some x y onCurve) =
        ((shortCurve a b).Φ (4 : ℤ)).eval x /
          ((shortCurve a b).ΨSq (4 : ℤ)).eval x := by
  have yNonzero :=
    Cryptopals.SchoofPsi11Exceptional.psi11_root_nonvertical
      a b x y onCurve root
  have psi3Nonzero := psi11_root_psi3_nonzero
    a b x y onCurve twoNonzero root
  have psi4Nonzero := psi11_root_psi4_nonzero
    a b x y onCurve twoNonzero root
  exact ⟨Cryptopals.SchoofPsi7GroupLaw.triple_x_eq_actual_division_formula
      a b x y onCurve twoNonzero yNonzero psi3Nonzero,
    Cryptopals.SchoofPsi7GroupLaw.quadruple_x_eq_actual_division_formula
      a b x y onCurve twoNonzero yNonzero psi4Nonzero⟩

end Cryptopals.SchoofPsi11Lower
