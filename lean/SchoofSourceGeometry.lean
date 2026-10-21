import SchoofRetryQueryBudget

/-! Connect mathematical torsion/scan certificates to the manual source
attempt without repeating coefficient transport or assuming a source-scan
postcondition. The root law and group Frobenius relation are explicit
mathematical obligations, to be discharged by each auxiliary-prime gate. -/
namespace Cryptopals.SchoofSourceGeometry

open Polynomial
open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofOddSourceRetry (baseCurve)

variable {K : Type} [Field K] [DecidableEq K]

theorem transport_killed {C D : WeierstrassCurve.Affine K} [C.IsElliptic] [D.IsElliptic]
    (same : C = D) (ell : Nat) (x y : K) (first : C.Nonsingular x y)
    (second : D.Nonsingular x y)
    (killed : ell • (WeierstrassCurve.Affine.Point.some x y first : C.Point) = 0) :
    ell • (WeierstrassCurve.Affine.Point.some x y second : D.Point) = 0 := by
  subst D
  simpa only [Subsingleton.elim first second] using killed

omit [DecidableEq K] in
theorem cubic_at (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (a b : Int) (x : K) :
    (poly p (baseCurve a b)).eval₂ hom x = x ^ 3 + (a : K) * x + (b : K) := by
  have aAt : (a : Polynomial (ZMod p)).eval₂ hom x = (a : K) :=
    map_intCast (Polynomial.eval₂RingHom hom x) a
  have bAt : (b : Polynomial (ZMod p)).eval₂ hom x = (b : K) :=
    map_intCast (Polynomial.eval₂RingHom hom x) b
  simp [poly, baseCurve, SchoofIntBridge.castCoefficients,
    aAt, bAt,
    SchoofTorsionRing.fromCoefficients_cons, SchoofTorsionRing.fromCoefficients_empty]
  ring

theorem on_curve (p : Nat) [Fact (Nat.Prime p)] (hom : ZMod p →+* K) (a b : Int)
    [(shortCurve (a : K) (b : K)).IsElliptic] (x y : K)
    (curve : y ^ 2 = (poly p (baseCurve a b)).eval₂ hom x) :
    (shortCurve (a : K) (b : K)).Nonsingular x y := by
  apply (shortCurve (a : K) (b : K)).equation_iff_nonsingular.mp
  rw [(shortCurve (a : K) (b : K)).equation_iff]
  simpa [shortCurve] using curve.trans (cubic_at p hom a b x)

theorem geometry_of_root_law (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (a b : Int) [(shortCurve (a : K) (b : K)).IsElliptic]
    (original : Polynomial (ZMod p)) (ell actual : Nat) (auxiliaryPrime : Nat.Prime ell)
    (rootLaw : ∀ x y (point : (shortCurve (a : K) (b : K)).Nonsingular x y),
      original.eval₂ hom x = 0 → ell • WeierstrassCurve.Affine.Point.some x y point = 0)
    (groupScan : ∀ point : (shortCurve (a : K) (b : K)).Point, ell • point = 0 →
      let frobenius := SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
      frobenius (frobenius point) + (p % ell) • point = actual • frobenius point) :
    SchoofSourceRetry.Geometry p hom original (baseCurve a b) a b ell actual := by
  intro x y root curve
  have point := on_curve p hom a b x y curve
  have killed := rootLaw x y point root
  have order : addOrderOf (WeierstrassCurve.Affine.Point.some x y point) = ell :=
    SchoofTraceCRT.prime_torsion_exact_order ell auxiliaryPrime _ (by simp) killed
  refine ⟨point, order, ?_⟩
  have scalar : p • WeierstrassCurve.Affine.Point.some x y point =
      (p % ell) • WeierstrassCurve.Affine.Point.some x y point := by
    simpa only [order] using (mod_addOrderOf_nsmul (WeierstrassCurve.Affine.Point.some x y point) p).symm
  rw [scalar]
  exact groupScan _ killed

end Cryptopals.SchoofSourceGeometry
