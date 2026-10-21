import SchoofPsi5GroupLaw
import ConcreteCurveBase

/-! The published challenge-59 curve: unconditional geometric
    five-division root and point-torsion correspondence. -/
namespace Cryptopals.SchoofPsi5Published

open Cryptopals.SchoofTorsionRing
open Cryptopals.QuadraticTwistCount

private abbrev field : ℕ := 233970423115425145524320034830162017933

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

theorem published_two_nonzero
    {K : Type*} [Field K] [Algebra (ZMod field) K] :
    (2 : K) ≠ 0 := by
  let hom := algebraMap (ZMod field) K
  have base : (2 : ZMod field) ≠ 0 := by decide
  have mapped : hom (2 : ZMod field) ≠ hom 0 :=
    (RingHom.injective hom).ne base
  change (2 : K) ≠ (0 : K)
  simpa only [map_ofNat, map_zero] using mapped

theorem published_curve_elliptic
    {K : Type*} [Field K] [Algebra (ZMod field) K] :
    (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).IsElliptic := by
  let hom := algebraMap (ZMod field) K
  have base : (Cryptopals.QuadraticTwistCount.shortCurve
      (-95051 : ZMod field) (11279326 : ZMod field)).IsElliptic := by
    exact Cryptopals.ConcreteCurve.base_elliptic
  have mapped : ((Cryptopals.QuadraticTwistCount.shortCurve
      (-95051 : ZMod field) (11279326 : ZMod field)).map hom).IsElliptic :=
    letI := base
    inferInstance
  have curveMap :
      (Cryptopals.QuadraticTwistCount.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).map hom =
      Cryptopals.QuadraticTwistCount.shortCurve
        (hom (-95051 : ZMod field)) (hom (11279326 : ZMod field)) := by
    ext <;> simp [Cryptopals.QuadraticTwistCount.shortCurve]
  rw [← curveMap]
  exact mapped

instance {K : Type*} [Field K] [Algebra (ZMod field) K] :
    (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).IsElliptic :=
  published_curve_elliptic

/-- On the published base curve, the source five-division root condition
    is equivalent to the genuine geometric five-torsion equation. The
    forward denominator hypotheses come from the explicit Bézout
    certificate, rather than being assumed. -/
theorem published_psi5_root_iff_five_torsion
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    (x y : K)
    (point :
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((algebraMap (ZMod field) K) (-95051 : ZMod field))
        ((algebraMap (ZMod field) K) (11279326 : ZMod field))).Nonsingular
          x y) :
    ((((Cryptopals.SchoofTorsionRing.shortCurve
      (-95051 : ZMod field) (11279326 : ZMod field)).preΨ (5 : ℤ)).map
        (algebraMap (ZMod field) K)).eval x = 0) ↔
      5 • (WeierstrassCurve.Affine.Point.some x y point) = 0 := by
  classical
  let hom := algebraMap (ZMod field) K
  let a : K := hom (-95051 : ZMod field)
  let b : K := hom (11279326 : ZMod field)
  have curveMap :
      (Cryptopals.SchoofTorsionRing.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).map hom =
      Cryptopals.SchoofTorsionRing.shortCurve a b := by
    ext <;> simp [Cryptopals.SchoofTorsionRing.shortCurve, a, b]
  have psiMap :
      ((Cryptopals.SchoofTorsionRing.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).preΨ
          (5 : ℤ)).map hom =
      (Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (5 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have psi2Map :
      ((Cryptopals.SchoofTorsionRing.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).Ψ₂Sq).map hom =
      (Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq := by
    rw [← WeierstrassCurve.map_Ψ₂Sq, curveMap]
  have psi3Map :
      ((Cryptopals.SchoofTorsionRing.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).Ψ₃).map hom =
      (Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃ := by
    rw [← WeierstrassCurve.map_Ψ₃, curveMap]
  have twoNonzero : (2 : K) ≠ 0 := published_two_nonzero
  constructor
  · intro root
    have localRoot :
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
          (5 : ℤ)).eval x = 0 := by
      rw [← psiMap]
      exact root
    obtain ⟨psi2, psi3⟩ :=
      Cryptopals.SchoofPsi5Initial.published_psi5_root_denominators_nonzero
        x root
    rw [psi2Map] at psi2
    rw [psi3Map] at psi3
    have curve : y ^ 2 = x ^ 3 + a * x + b := by
      have h := point.1
      rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff] at h
      simpa [Cryptopals.QuadraticTwistCount.shortCurve] using h
    have psi2Eval :
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x =
          4 * y ^ 2 := by
      simp [Cryptopals.SchoofTorsionRing.shortCurve,
        WeierstrassCurve.Ψ₂Sq, WeierstrassCurve.b₂,
        WeierstrassCurve.b₄, WeierstrassCurve.b₆]
      rw [curve]
      ring
    have yNonzero : y ≠ 0 := by
      intro zeroY
      rw [psi2Eval, zeroY] at psi2
      simp at psi2
    exact Cryptopals.SchoofPsi5GroupLaw.psi5_root_implies_five_torsion
      a b x y point twoNonzero yNonzero psi3 localRoot
  · intro torsion
    rw [psiMap]
    exact Cryptopals.SchoofPsi5GroupLaw.five_torsion_implies_psi5_root
      a b x y point twoNonzero torsion

/-- Every one of the twelve geometric roots gives a genuine nonzero
    point of order five; the square root exists in the algebraic closure
    and its ordinate is nonzero by the denominator certificate. -/
theorem published_psi5_root_lifts_to_five_torsion
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K]
    (x : K)
    (root : x ∈ ((Cryptopals.SchoofTorsionRing.shortCurve
      (-95051 : ZMod field) (11279326 : ZMod field)).preΨ
        (5 : ℤ)).rootSet K) :
    ∃ (y : K)
      (point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((algebraMap (ZMod field) K) (-95051 : ZMod field))
        ((algebraMap (ZMod field) K) (11279326 : ZMod field))).Nonsingular
          x y),
      y ≠ 0 ∧
        5 • (WeierstrassCurve.Affine.Point.some x y point) = 0 := by
  let hom := algebraMap (ZMod field) K
  let a : K := hom (-95051 : ZMod field)
  let b : K := hom (11279326 : ZMod field)
  have mappedRoot :
      ((((Cryptopals.SchoofTorsionRing.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).preΨ
          (5 : ℤ)).map hom).eval x = 0) := by
    have h := Polynomial.aeval_eq_zero_of_mem_rootSet root
    simpa only [Polynomial.aeval_def, Polynomial.eval₂_eq_eval_map]
      using h
  obtain ⟨psi2, _⟩ :=
    Cryptopals.SchoofPsi5Initial.published_psi5_root_denominators_nonzero
      x mappedRoot
  have curveMap :
      (Cryptopals.SchoofTorsionRing.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).map hom =
      Cryptopals.SchoofTorsionRing.shortCurve a b := by
    ext <;> simp [Cryptopals.SchoofTorsionRing.shortCurve, a, b]
  rw [← WeierstrassCurve.map_Ψ₂Sq, curveMap] at psi2
  have psi2Eval :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₂Sq).eval x =
        4 * (x ^ 3 + a * x + b) := by
    simp [Cryptopals.SchoofTorsionRing.shortCurve,
      WeierstrassCurve.Ψ₂Sq, WeierstrassCurve.b₂,
      WeierstrassCurve.b₄, WeierstrassCurve.b₆]
    ring
  have cubicNonzero : x ^ 3 + a * x + b ≠ 0 := by
    intro zero
    rw [psi2Eval, zero] at psi2
    simp at psi2
  obtain ⟨y, square⟩ := IsAlgClosed.exists_pow_nat_eq
    (x ^ 3 + a * x + b) (by decide : 0 < 2)
  have yNonzero : y ≠ 0 := by
    intro zero
    exact cubicNonzero (by simpa [zero] using square.symm)
  have onCurve :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Equation x y := by
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff]
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using square
  have point :=
    (Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff_nonsingular.mp
      onCurve
  refine ⟨y, point, yNonzero, ?_⟩
  exact (published_psi5_root_iff_five_torsion x y point).mp mappedRoot

end Cryptopals.SchoofPsi5Published
