import SchoofPsi7DoubleTwice
import SchoofPsi5Triple
import SchoofProjectiveGroup
import SchoofTorsionFibers

/-! The fourth division-polynomial x-quotient denotes the actual fourth
    multiple on every nonexceptional short-Weierstrass point. -/

namespace Cryptopals.SchoofPsi7GroupLaw

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofPsi7DoubleTwice
open Cryptopals.SchoofPsi5Double
open Cryptopals.SchoofPsi5Triple

private theorem point_of_groupAffine_some
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) (point : (shortCurve a b).Point)
    (u v : K) (coordinate : groupAffine a b point = some (u, v)) :
    ∃ proof : (shortCurve a b).Nonsingular u v,
      point = WeierstrassCurve.Affine.Point.some u v proof := by
  cases point with
  | zero => simp [groupAffine] at coordinate
  | some x y proof =>
      simp only [groupAffine, Option.some.injEq,
        Prod.mk.injEq] at coordinate
      rcases coordinate with ⟨rfl, rfl⟩
      exact ⟨proof, rfl⟩

/-- The classical third division quotient is the x-coordinate of the
    actual tripled point, with its exceptional chord excluded by Ψ₃. -/
theorem triple_x_eq_actual_division_formula
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3Nonzero : ((shortCurve a b).Ψ₃).eval x ≠ 0) :
    xCoord a b
        (3 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      ((shortCurve a b).Φ (3 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (3 : ℤ)).eval x := by
  let point : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := onCurve.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  let slope := (3 * x ^ 2 + a) / (2 * y)
  let doubleX := slope ^ 2 - 2 * x
  let doubleY := slope * (x - doubleX) - y
  have twiceAffine : groupAffine a b (2 • point) =
      some (doubleX, doubleY) := by
    change groupAffine a b (point + point) = _
    exact group_double_nonvertical a b x y onCurve twoNonzero yNonzero
  obtain ⟨doubleOnCurve, twicePoint⟩ :=
    point_of_groupAffine_some a b (2 • point)
      doubleX doubleY twiceAffine
  have differentX : doubleX ≠ x :=
    double_x_ne_original_of_psi3_nonzero a b x y curve
      twoNonzero yNonzero psi3Nonzero
  let tripleSlope := (y - doubleY) / (x - doubleX)
  let tripleX := tripleSlope ^ 2 - doubleX - x
  let tripleY := tripleSlope * (doubleX - tripleX) - doubleY
  have thriceAffine : groupAffine a b (3 • point) =
      some (tripleX, tripleY) := by
    have three : 3 • point = (2 • point) + point := by
      rw [show (3 : ℕ) = 2 + 1 by decide, add_nsmul]
      simp
    rw [three, twicePoint]
    exact group_add_distinct a b doubleX doubleY x y
      doubleOnCurve onCurve differentX
  have thriceX : xCoord a b (3 • point) = tripleX := by
    simp [xCoord, pointX, thriceAffine]
  change xCoord a b (3 • point) = _
  rw [thriceX, WeierstrassCurve.ΨSq_three]
  simpa [tripleX, tripleSlope, doubleX, doubleY, slope,
    Cryptopals.QuadraticTwistCount.shortCurve,
    Cryptopals.SchoofTorsionRing.shortCurve] using
    (triple_x_eq_division_formula a b x y curve
      twoNonzero yNonzero psi3Nonzero)

theorem triple_nonzero_of_psi3_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3Nonzero : ((shortCurve a b).Ψ₃).eval x ≠ 0) :
    3 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 := by
  intro zero
  have root := hostPsi3_root_of_three_torsion a b x y onCurve
    twoNonzero yNonzero zero
  apply psi3Nonzero
  simpa [Cryptopals.SchoofTorsionRing.hostPsi3_eq_classical,
    Cryptopals.QuadraticTwistCount.shortCurve,
    Cryptopals.SchoofTorsionRing.shortCurve] using root

theorem quadruple_nonzero_of_psi4_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi4Nonzero : ((shortCurve a b).preΨ₄).eval x ≠ 0) :
    4 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 := by
  let point : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := onCurve.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  let slope := (3 * x ^ 2 + a) / (2 * y)
  let doubleX := slope ^ 2 - 2 * x
  let doubleY := slope * (x - doubleX) - y
  have twiceAffine : groupAffine a b (2 • point) =
      some (doubleX, doubleY) := by
    change groupAffine a b (point + point) = _
    exact group_double_nonvertical a b x y onCurve twoNonzero yNonzero
  obtain ⟨doubleOnCurve, twicePoint⟩ :=
    point_of_groupAffine_some a b (2 • point)
      doubleX doubleY twiceAffine
  have doubleYNonzero : doubleY ≠ 0 :=
    (double_y_nonzero_iff_psi4_nonzero
      a b x y curve twoNonzero yNonzero).mpr psi4Nonzero
  have fourthAffine : groupAffine a b (4 • point) = some
      (((3 * doubleX ^ 2 + a) / (2 * doubleY)) ^ 2 - 2 * doubleX,
       (3 * doubleX ^ 2 + a) / (2 * doubleY) *
         (doubleX - (((3 * doubleX ^ 2 + a) / (2 * doubleY)) ^ 2 -
           2 * doubleX)) - doubleY) := by
    have four : 4 • point = (2 • point) + (2 • point) := by
      rw [show (4 : ℕ) = 2 + 2 by decide, add_nsmul]
    rw [four, twicePoint]
    exact group_double_nonvertical a b doubleX doubleY
      doubleOnCurve twoNonzero doubleYNonzero
  intro zero
  have h := congrArg (groupAffine a b) zero
  rw [fourthAffine] at h
  simp [groupAffine] at h

theorem quadruple_x_eq_actual_division_formula
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi4Nonzero : ((shortCurve a b).preΨ₄).eval x ≠ 0) :
    xCoord a b
        (4 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      ((shortCurve a b).Φ (4 : ℤ)).eval x /
        ((shortCurve a b).ΨSq (4 : ℤ)).eval x := by
  let point : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := onCurve.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  let slope := (3 * x ^ 2 + a) / (2 * y)
  let doubleX := slope ^ 2 - 2 * x
  let doubleY := slope * (x - doubleX) - y
  have twiceAffine : groupAffine a b (2 • point) =
      some (doubleX, doubleY) := by
    change groupAffine a b (point + point) = _
    exact group_double_nonvertical a b x y onCurve twoNonzero yNonzero
  obtain ⟨doubleOnCurve, twicePoint⟩ :=
    point_of_groupAffine_some a b (2 • point)
      doubleX doubleY twiceAffine
  have doubleYNonzero : doubleY ≠ 0 :=
    (double_y_nonzero_iff_psi4_nonzero
      a b x y curve twoNonzero yNonzero).mpr psi4Nonzero
  let quadrupleX := ((3 * doubleX ^ 2 + a) / (2 * doubleY)) ^ 2 -
    2 * doubleX
  let quadrupleY := (3 * doubleX ^ 2 + a) / (2 * doubleY) *
    (doubleX - quadrupleX) - doubleY
  have fourthAffine : groupAffine a b (4 • point) =
      some (quadrupleX, quadrupleY) := by
    have four : 4 • point = (2 • point) + (2 • point) := by
      rw [show (4 : ℕ) = 2 + 2 by decide, add_nsmul]
    rw [four, twicePoint]
    exact group_double_nonvertical a b doubleX doubleY
      doubleOnCurve twoNonzero doubleYNonzero
  have fourthX : xCoord a b (4 • point) = quadrupleX := by
    simp [xCoord, pointX, fourthAffine]
  change xCoord a b (4 • point) = _
  rw [fourthX]
  exact quadruple_x_eq_division_formula a b x y curve
    twoNonzero yNonzero psi4Nonzero

/-- The nonexceptional seven-division test annihilates the actual point;
    no independently supplied rational-coordinate or point-law premises. -/
theorem psi7_root_implies_seven_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3Nonzero : ((shortCurve a b).Ψ₃).eval x ≠ 0)
    (psi4Nonzero : ((shortCurve a b).preΨ₄).eval x ≠ 0)
    (root : ((shortCurve a b).preΨ (7 : ℤ)).eval x = 0) :
    7 • WeierstrassCurve.Affine.Point.some x y onCurve = 0 := by
  let point : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have tripleDenominator :
      ((shortCurve a b).ΨSq (3 : ℤ)).eval x ≠ 0 := by
    rw [WeierstrassCurve.ΨSq_three, Polynomial.eval_pow]
    exact pow_ne_zero 2 psi3Nonzero
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := onCurve.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have psi2Eq : ((shortCurve a b).Ψ₂Sq).eval x = 4 * y ^ 2 := by
    simp [shortCurve, WeierstrassCurve.Ψ₂Sq,
      WeierstrassCurve.b₂, WeierstrassCurve.b₄,
      WeierstrassCurve.b₆]
    rw [curve]
    ring
  have psi2Nonzero : ((shortCurve a b).Ψ₂Sq).eval x ≠ 0 := by
    rw [psi2Eq]
    have fourNonzero : (4 : K) ≠ 0 := by
      have four : (4 : K) = 2 * 2 := by ring
      rw [four]
      exact mul_ne_zero twoNonzero twoNonzero
    exact mul_ne_zero fourNonzero (pow_ne_zero 2 yNonzero)
  have quadrupleDenominator :
      ((shortCurve a b).ΨSq (4 : ℤ)).eval x ≠ 0 := by
    rw [WeierstrassCurve.ΨSq_four]
    simp only [Polynomial.eval_mul, Polynomial.eval_pow]
    exact mul_ne_zero (pow_ne_zero 2 psi4Nonzero) psi2Nonzero
  exact Cryptopals.SchoofPsi7Initial.psi7_root_implies_seven_torsion_of_coordinate_formulas
    a b x point
    (WeierstrassCurve.Affine.Point.some_ne_zero onCurve)
    (triple_nonzero_of_psi3_nonzero a b x y onCurve
      twoNonzero yNonzero psi3Nonzero)
    (quadruple_nonzero_of_psi4_nonzero a b x y onCurve
      twoNonzero yNonzero psi4Nonzero)
    tripleDenominator quadrupleDenominator
    (triple_x_eq_actual_division_formula a b x y onCurve
      twoNonzero yNonzero psi3Nonzero)
    (quadruple_x_eq_actual_division_formula a b x y onCurve
      twoNonzero yNonzero psi4Nonzero)
    root

/-- Two-way seventh division law on the nonexceptional affine branch. -/
theorem psi7_root_iff_seven_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi3Nonzero : ((shortCurve a b).Ψ₃).eval x ≠ 0)
    (psi4Nonzero : ((shortCurve a b).preΨ₄).eval x ≠ 0) :
    ((shortCurve a b).preΨ (7 : ℤ)).eval x = 0 ↔
      7 • WeierstrassCurve.Affine.Point.some x y onCurve = 0 := by
  constructor
  · exact psi7_root_implies_seven_torsion a b x y onCurve
      twoNonzero yNonzero psi3Nonzero psi4Nonzero
  · intro torsion
    let point : (shortCurve a b).Point :=
      WeierstrassCurve.Affine.Point.some x y onCurve
    have tripleDenominator :
        ((shortCurve a b).ΨSq (3 : ℤ)).eval x ≠ 0 := by
      rw [WeierstrassCurve.ΨSq_three, Polynomial.eval_pow]
      exact pow_ne_zero 2 psi3Nonzero
    have curve : y ^ 2 = x ^ 3 + a * x + b := by
      have h := onCurve.1
      rw [(shortCurve a b).equation_iff] at h
      simpa [shortCurve] using h
    have psi2Eq : ((shortCurve a b).Ψ₂Sq).eval x = 4 * y ^ 2 := by
      simp [shortCurve, WeierstrassCurve.Ψ₂Sq,
        WeierstrassCurve.b₂, WeierstrassCurve.b₄,
        WeierstrassCurve.b₆]
      rw [curve]
      ring
    have psi2Nonzero : ((shortCurve a b).Ψ₂Sq).eval x ≠ 0 := by
      rw [psi2Eq]
      have fourNonzero : (4 : K) ≠ 0 := by
        have four : (4 : K) = 2 * 2 := by ring
        rw [four]
        exact mul_ne_zero twoNonzero twoNonzero
      exact mul_ne_zero fourNonzero (pow_ne_zero 2 yNonzero)
    have quadrupleDenominator :
        ((shortCurve a b).ΨSq (4 : ℤ)).eval x ≠ 0 := by
      rw [WeierstrassCurve.ΨSq_four]
      simp only [Polynomial.eval_mul, Polynomial.eval_pow]
      exact mul_ne_zero (pow_ne_zero 2 psi4Nonzero) psi2Nonzero
    have split : 3 • point + 4 • point = 0 := by
      change 7 • point = 0 at torsion
      rwa [show (7 : ℕ) = 3 + 4 by decide, add_nsmul] at torsion
    have sameX : xCoord a b (3 • point) =
        xCoord a b (4 • point) := by
      have opposite := (add_eq_zero_iff_eq_neg).mp split
      calc
        xCoord a b (3 • point) = xCoord a b (-(4 • point)) := by
          rw [opposite]
        _ = xCoord a b (4 • point) := xCoord_neg a b _
    apply (Cryptopals.SchoofPsi7Initial.classical_psi7_root_iff_triple_quadruple_x
      a b x tripleDenominator quadrupleDenominator).mpr
    rw [triple_x_eq_actual_division_formula a b x y onCurve
      twoNonzero yNonzero psi3Nonzero,
      quadruple_x_eq_actual_division_formula a b x y onCurve
        twoNonzero yNonzero psi4Nonzero] at sameX
    simpa [Cryptopals.QuadraticTwistCount.shortCurve,
      Cryptopals.SchoofTorsionRing.shortCurve] using sameX

theorem seven_torsion_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (torsion :
      7 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    y ≠ 0 := by
  intro zeroY
  subst y
  let point : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x 0 onCurve
  have doubleZero : 2 • point = 0 := by
    apply groupAffine_injective a b
    simp only [two_nsmul]
    rw [group_double_vertical a b x onCurve]
    rfl
  have sixZero : 6 • point = 0 := by
    rw [show (6 : ℕ) = 2 * 3 by decide, mul_nsmul, doubleZero]
    simp
  have sevenEq : 7 • point = point := by
    rw [show (7 : ℕ) = 6 + 1 by decide, add_nsmul, sixZero]
    simp
  change 7 • point = 0 at torsion
  rw [sevenEq] at torsion
  exact (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) torsion

theorem seven_torsion_psi3_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      7 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((shortCurve a b).Ψ₃).eval x ≠ 0 := by
  intro psi3Zero
  let point : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have hostRoot :
      (Cryptopals.SchoofTorsionRing.hostPsi3 a b).eval x = 0 := by
    simpa [Cryptopals.SchoofTorsionRing.hostPsi3_eq_classical,
      Cryptopals.QuadraticTwistCount.shortCurve,
      Cryptopals.SchoofTorsionRing.shortCurve] using psi3Zero
  have threeZero : 3 • point = 0 :=
    three_torsion_of_hostPsi3_root a b x y onCurve twoNonzero
      (seven_torsion_nonvertical a b x y onCurve torsion) hostRoot
  have sixZero : 6 • point = 0 := by
    rw [show (6 : ℕ) = 3 * 2 by decide, mul_nsmul, threeZero]
    simp
  have sevenEq : 7 • point = point := by
    rw [show (7 : ℕ) = 6 + 1 by decide, add_nsmul, sixZero]
    simp
  change 7 • point = 0 at torsion
  rw [sevenEq] at torsion
  exact (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) torsion

theorem psi4_zero_implies_four_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) (yNonzero : y ≠ 0)
    (psi4Zero : ((shortCurve a b).preΨ₄).eval x = 0) :
    4 • WeierstrassCurve.Affine.Point.some x y onCurve = 0 := by
  let point : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := onCurve.1
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  let slope := (3 * x ^ 2 + a) / (2 * y)
  let doubleX := slope ^ 2 - 2 * x
  let doubleY := slope * (x - doubleX) - y
  have twiceAffine : groupAffine a b (2 • point) =
      some (doubleX, doubleY) := by
    change groupAffine a b (point + point) = _
    exact group_double_nonvertical a b x y onCurve twoNonzero yNonzero
  have doubleYZero : doubleY = 0 := by
    by_contra nonzero
    exact ((double_y_nonzero_iff_psi4_nonzero
      a b x y curve twoNonzero yNonzero).mp nonzero) psi4Zero
  have twiceZeroAffine : groupAffine a b (2 • point) =
      some (doubleX, 0) := by
    rw [twiceAffine, doubleYZero]
  obtain ⟨doubleOnZero, twiceZeroPoint⟩ :=
    point_of_groupAffine_some a b (2 • point)
      doubleX 0 twiceZeroAffine
  have four : 4 • point = (2 • point) + (2 • point) := by
    rw [show (4 : ℕ) = 2 + 2 by decide, add_nsmul]
  rw [four, twiceZeroPoint]
  apply groupAffine_injective a b
  rw [group_double_vertical a b doubleX doubleOnZero]
  rfl

theorem seven_torsion_psi4_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      7 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((shortCurve a b).preΨ₄).eval x ≠ 0 := by
  intro psi4Zero
  let point : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have fourZero : 4 • point = 0 :=
    psi4_zero_implies_four_torsion a b x y onCurve twoNonzero
      (seven_torsion_nonvertical a b x y onCurve torsion) psi4Zero
  have threeZero : 3 • point = 0 := by
    change 7 • point = 0 at torsion
    rw [show (7 : ℕ) = 4 + 3 by decide, add_nsmul, fourZero,
      zero_add] at torsion
    exact torsion
  have oneZero : point = 0 := by
    have three : 3 • point = (4 • point) - point := by
      rw [show (4 : ℕ) = 3 + 1 by decide, add_nsmul]
      simp
    rw [three, fourZero] at threeZero
    simp at threeZero
  exact (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) oneZero

/-- Every actual seven-torsion affine point satisfies the seventh division
    polynomial, with no exceptional-denominator hypotheses. -/
theorem seven_torsion_implies_psi7_root
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      7 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((shortCurve a b).preΨ (7 : ℤ)).eval x = 0 := by
  exact (psi7_root_iff_seven_torsion a b x y onCurve twoNonzero
    (seven_torsion_nonvertical a b x y onCurve torsion)
    (seven_torsion_psi3_nonzero a b x y onCurve twoNonzero torsion)
    (seven_torsion_psi4_nonzero a b x y onCurve twoNonzero torsion)).mpr
      torsion

end Cryptopals.SchoofPsi7GroupLaw
