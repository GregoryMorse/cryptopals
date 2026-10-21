import SchoofPsi5Triple
import SchoofProjectiveGroup

/-! Actual group-law consequences of the algebraic five-division formulas. -/
namespace Cryptopals.SchoofPsi5GroupLaw

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi5Double
open Cryptopals.SchoofPsi5Triple
open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup
open Polynomial

/-- The final group-theoretic step: distinct doubled and tripled points
    with the same x-coordinate are negatives, hence five times the
    original point is zero. -/
theorem same_x_double_triple_implies_five_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point)
    (nonzero : P ≠ 0)
    (u v w : K)
    (doublePoint :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular u v)
    (triplePoint :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular u w)
    (twice : 2 • P = WeierstrassCurve.Affine.Point.some u v doublePoint)
    (thrice : 3 • P = WeierstrassCurve.Affine.Point.some u w triplePoint) :
    5 • P = 0 := by
  by_cases equalY : v = w
  · subst w
    have equalPoints : 2 • P = 3 • P := by
      rw [twice, thrice]
    have three : 3 • P = 2 • P + P := by
      rw [show (3 : ℕ) = 2 + 1 by decide, add_nsmul]
      simp
    rw [three] at equalPoints
    have canceled : (2 • P) + 0 = (2 • P) + P := by
      simpa using equalPoints
    exact False.elim (nonzero (add_left_cancel canceled).symm)
  · have opposite :
        WeierstrassCurve.Affine.Point.some u v doublePoint +
          WeierstrassCurve.Affine.Point.some u w triplePoint = 0 := by
      apply groupAffine_injective a b
      rw [group_add_opposite a b u v u w doublePoint
        triplePoint rfl equalY]
      rfl
    rw [show (5 : ℕ) = 2 + 3 by decide, add_nsmul,
      twice, thrice]
    exact opposite

private theorem point_of_groupAffine_some
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K)
    (P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point)
    (u v : K)
    (coordinate : groupAffine a b P = some (u, v)) :
    ∃ proof :
        (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular u v,
      P = WeierstrassCurve.Affine.Point.some u v proof := by
  cases P with
  | zero => simp [groupAffine] at coordinate
  | some x y proof =>
      simp only [groupAffine, Option.some.injEq,
        Prod.mk.injEq] at coordinate
      rcases coordinate with ⟨rfl, rfl⟩
      exact ⟨proof, rfl⟩

/-- For any elliptic short curve in odd characteristic, a five-division
    root with nonzero doubling and tripling denominators kills the
    corresponding actual group point. -/
theorem psi5_root_implies_five_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (point :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (yNonzero : y ≠ 0)
    (psi3Nonzero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0)
    (root :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (5 : ℤ)).eval x = 0) :
    5 • (WeierstrassCurve.Affine.Point.some x y point) = 0 := by
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y point
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := point.1
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff] at h
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using h
  have psi2Nonzero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x ≠ 0 := by
    have twoSquare : (4 : K) ≠ 0 := by
      have four : (4 : K) = 2 * 2 := by ring
      rw [four]
      exact mul_ne_zero twoNonzero twoNonzero
    have value :
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x =
          4 * y ^ 2 := by
      simp [Cryptopals.SchoofTorsionRing.shortCurve,
        WeierstrassCurve.Ψ₂Sq, WeierstrassCurve.b₂,
        WeierstrassCurve.b₄, WeierstrassCurve.b₆]
      rw [curve]
      ring
    rw [value]
    exact mul_ne_zero twoSquare (pow_ne_zero 2 yNonzero)
  have rationalEqual :=
    (Cryptopals.SchoofPsi5Initial.classical_psi5_root_iff_double_triple_x
      a b x psi2Nonzero psi3Nonzero).mp root
  let slope := (3 * x ^ 2 + a) / (2 * y)
  let u := slope ^ 2 - 2 * x
  let v := slope * (x - u) - y
  have doubled : groupAffine a b (P + P) = some (u, v) := by
    simpa [P, u, v, slope] using
      group_double_nonvertical a b x y point twoNonzero yNonzero
  obtain ⟨doublePoint, twice⟩ :=
    point_of_groupAffine_some a b (P + P) u v doubled
  have twiceNsmul : 2 • P =
      WeierstrassCurve.Affine.Point.some u v doublePoint := by
    simpa only [two_nsmul] using twice
  have differentX : u ≠ x :=
    double_x_ne_original_of_psi3_nonzero a b x y curve
      twoNonzero yNonzero psi3Nonzero
  let tripleSlope := (y - v) / (x - u)
  let tripleX := tripleSlope ^ 2 - u - x
  let tripleY := tripleSlope * (u - tripleX) - v
  have tripled : groupAffine a b
      (WeierstrassCurve.Affine.Point.some u v doublePoint + P) =
        some (tripleX, tripleY) := by
    simpa [P, tripleSlope, tripleX, tripleY] using
      group_add_distinct a b u v x y doublePoint point differentX
  obtain ⟨triplePoint, thrice⟩ :=
    point_of_groupAffine_some a b
      (WeierstrassCurve.Affine.Point.some u v doublePoint + P)
      tripleX tripleY tripled
  have thriceNsmul : 3 • P =
      WeierstrassCurve.Affine.Point.some tripleX tripleY triplePoint := by
    rw [show (3 : ℕ) = 2 + 1 by decide, add_nsmul]
    simpa [twiceNsmul, P] using thrice
  have sameX : u = tripleX := calc
    u = ((X * (Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq -
      (Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x) /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x :=
      double_x_eq_division_formula a b x y curve twoNonzero yNonzero
    _ = ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ (3 : ℤ)).eval x /
        (((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x) ^ 2 :=
      rationalEqual
    _ = tripleX :=
      (triple_x_eq_division_formula a b x y curve
        twoNonzero yNonzero psi3Nonzero).symm
  have triplePointAtU :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular
        u tripleY := by
    rw [sameX]
    exact triplePoint
  have thriceAtU : 3 • P =
      WeierstrassCurve.Affine.Point.some u tripleY triplePointAtU := by
    rw [thriceNsmul]
    apply groupAffine_injective a b
    simp [groupAffine, sameX]
  exact same_x_double_triple_implies_five_torsion a b P
    (WeierstrassCurve.Affine.Point.some_ne_zero point)
    u v tripleY doublePoint triplePointAtU twiceNsmul thriceAtU

/-- A nonidentity point killed by five cannot be a vertical
    two-torsion point. -/
theorem five_torsion_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (point :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (torsion :
      5 • (WeierstrassCurve.Affine.Point.some x y point) = 0) :
    y ≠ 0 := by
  intro zeroY
  subst y
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x 0 point
  have doubleZero : 2 • P = 0 := by
    apply groupAffine_injective a b
    simp only [two_nsmul]
    rw [group_double_vertical a b x point]
    rfl
  have three : 3 • P = P := by
    rw [show (3 : ℕ) = 2 + 1 by decide, add_nsmul,
      doubleZero]
    simp
  have five : 5 • P = P := by
    rw [show (5 : ℕ) = 2 + 3 by decide, add_nsmul,
      doubleZero, three]
    simp
  change 5 • P = 0 at torsion
  rw [five] at torsion
  exact (WeierstrassCurve.Affine.Point.some_ne_zero point) torsion

/-- Five-torsion and three-torsion cannot meet at a finite nonzero
    point; therefore tripling uses its nonexceptional denominator. -/
theorem five_torsion_psi3_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (point :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      5 • (WeierstrassCurve.Affine.Point.some x y point) = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0 := by
  intro zeroPsi3
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y point
  have hostRoot :
      (Cryptopals.SchoofTorsionRing.hostPsi3 a b).eval x = 0 := by
    rwa [Cryptopals.SchoofTorsionRing.hostPsi3_eq_classical]
  have threeZero : 3 • P = 0 :=
    three_torsion_of_hostPsi3_root a b x y point twoNonzero
      (five_torsion_nonvertical a b x y point torsion) hostRoot
  have twoZero : 2 • P = 0 := by
    have five : 5 • P = 2 • P + 3 • P := by
      rw [show (5 : ℕ) = 2 + 3 by decide, add_nsmul]
    change 5 • P = 0 at torsion
    rw [five, threeZero, add_zero] at torsion
    exact torsion
  have three : 3 • P = P := by
    rw [show (3 : ℕ) = 2 + 1 by decide, add_nsmul,
      twoZero]
    simp
  rw [three] at threeZero
  exact (WeierstrassCurve.Affine.Point.some_ne_zero point) threeZero

/-- Conversely, the actual five-torsion equation makes the doubling
    and tripling x-coordinates coincide, hence forces `psi_5` to vanish. -/
theorem five_torsion_implies_psi5_root
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (point :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      5 • (WeierstrassCurve.Affine.Point.some x y point) = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (5 : ℤ)).eval x = 0 := by
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y point
  have yNonzero := five_torsion_nonvertical a b x y point torsion
  have psi3Nonzero := five_torsion_psi3_nonzero
    a b x y point twoNonzero torsion
  have curve : y ^ 2 = x ^ 3 + a * x + b := by
    have h := point.1
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff] at h
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using h
  have psi2Nonzero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x ≠ 0 := by
    have twoSquare : (4 : K) ≠ 0 := by
      have four : (4 : K) = 2 * 2 := by ring
      rw [four]
      exact mul_ne_zero twoNonzero twoNonzero
    have value :
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x =
          4 * y ^ 2 := by
      simp [Cryptopals.SchoofTorsionRing.shortCurve,
        WeierstrassCurve.Ψ₂Sq, WeierstrassCurve.b₂,
        WeierstrassCurve.b₄, WeierstrassCurve.b₆]
      rw [curve]
      ring
    rw [value]
    exact mul_ne_zero twoSquare (pow_ne_zero 2 yNonzero)
  let slope := (3 * x ^ 2 + a) / (2 * y)
  let u := slope ^ 2 - 2 * x
  let v := slope * (x - u) - y
  have doubled : groupAffine a b (P + P) = some (u, v) := by
    simpa [P, u, v, slope] using
      group_double_nonvertical a b x y point twoNonzero yNonzero
  obtain ⟨doublePoint, twice⟩ :=
    point_of_groupAffine_some a b (P + P) u v doubled
  have twiceNsmul : 2 • P =
      WeierstrassCurve.Affine.Point.some u v doublePoint := by
    simpa only [two_nsmul] using twice
  have differentX : u ≠ x :=
    double_x_ne_original_of_psi3_nonzero a b x y curve
      twoNonzero yNonzero psi3Nonzero
  let tripleSlope := (y - v) / (x - u)
  let tripleX := tripleSlope ^ 2 - u - x
  let tripleY := tripleSlope * (u - tripleX) - v
  have tripled : groupAffine a b
      (WeierstrassCurve.Affine.Point.some u v doublePoint + P) =
        some (tripleX, tripleY) := by
    simpa [P, tripleSlope, tripleX, tripleY] using
      group_add_distinct a b u v x y doublePoint point differentX
  have thriceAffine : groupAffine a b (3 • P) =
      some (tripleX, tripleY) := by
    rw [show (3 : ℕ) = 2 + 1 by decide, add_nsmul,
      twiceNsmul]
    simpa [P] using tripled
  have fiveSplit : 2 • P + 3 • P = 0 := by
    change 5 • P = 0 at torsion
    rw [show (5 : ℕ) = 2 + 3 by decide, add_nsmul] at torsion
    exact torsion
  have opposite :
      (3 • P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point) =
        -((2 • P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point)) := by
    calc
      3 • P = -(2 • P) + (2 • P + 3 • P) := by
        simp
      _ = -(2 • P) + 0 := by rw [fiveSplit]
      _ = -(2 • P) := by simp
  have negAffine : groupAffine a b
      (-(WeierstrassCurve.Affine.Point.some u v doublePoint)) =
        some (u, -v) := by
    rw [WeierstrassCurve.Affine.Point.neg_some]
    simp [groupAffine, Cryptopals.QuadraticTwistCount.shortCurve,
      WeierstrassCurve.Affine.negY]
  have sameX : tripleX = u := by
    have image := congrArg (groupAffine a b) opposite
    rw [thriceAffine, twiceNsmul, negAffine] at image
    exact (Prod.mk.inj (Option.some.inj image)).1
  apply (Cryptopals.SchoofPsi5Initial.classical_psi5_root_iff_double_triple_x
    a b x psi2Nonzero psi3Nonzero).mpr
  calc
    ((X * (Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq -
      (Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x) /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x =
      u := (double_x_eq_division_formula a b x y curve
        twoNonzero yNonzero).symm
    _ = tripleX := sameX.symm
    _ = ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ (3 : ℤ)).eval x /
        (((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x) ^ 2 :=
      triple_x_eq_division_formula a b x y curve
        twoNonzero yNonzero psi3Nonzero

/-- The complete two-way five-division law for finite points on any
    short elliptic curve in odd characteristic. -/
theorem psi5_root_iff_five_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (point :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (yNonzero : y ≠ 0)
    (psi3Nonzero :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (5 : ℤ)).eval x = 0 ↔
      5 • (WeierstrassCurve.Affine.Point.some x y point) = 0 := by
  constructor
  · exact psi5_root_implies_five_torsion a b x y point
      twoNonzero yNonzero psi3Nonzero
  · exact five_torsion_implies_psi5_root a b x y point twoNonzero

end Cryptopals.SchoofPsi5GroupLaw
