import SchoofPsi11RootLaw
import SchoofPsi11ClassicalFinal

/-! Every published Ψ₁₁ root in an algebraic closure is the x-coordinate
    of a genuine nonzero eleven-torsion point. -/
namespace Cryptopals.SchoofPsi11PublishedRootLaw

open Cryptopals.SchoofPsi7PublishedBase
open Cryptopals.SchoofPsi7PublishedData
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem published_psi11_roots_lift_to_torsion
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (x : K)
    (root : x ∈ ((shortCurve (-95051 : ZMod field)
      (11279326 : ZMod field)).preΨ (11 : ℤ)).rootSet K) :
    ∃ point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point,
      point ≠ 0 ∧ 11 • point = 0 ∧
        Cryptopals.SchoofTorsionFibers.xCoord
          ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point = x := by
  let hom := algebraMap (ZMod field) K
  let base := shortCurve (-95051 : ZMod field) (11279326 : ZMod field)
  let lifted := shortCurve ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)
  have ha : hom (-95051 : ZMod field) = ((-95051 : ℤ) : K) := by
    have hn : hom (95051 : ZMod field) = (95051 : K) := by
      exact map_natCast hom 95051
    simp only [map_neg, hn, Int.cast_neg]
    norm_num
  have hb : hom (11279326 : ZMod field) = ((11279326 : ℤ) : K) :=
    map_intCast hom (11279326 : ℤ)
  have curveMap : base.map hom = lifted := by
    ext <;> simp [base, lifted, shortCurve, ha, hb]
  have psiMap : (base.preΨ (11 : ℤ)).map hom = lifted.preΨ (11 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have rootK : (lifted.preΨ (11 : ℤ)).eval x = 0 := by
    have h : (base.preΨ (11 : ℤ)).eval₂ hom x = 0 := by
      simpa [base, hom, Polynomial.aeval_def] using
        (Polynomial.aeval_eq_zero_of_mem_rootSet root)
    rw [← Polynomial.eval_map, psiMap] at h
    exact h
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne twoBase
    simpa only [map_ofNat, map_zero] using mapped
  exact Cryptopals.SchoofPsi11RootLaw.psi11_root_lifts_to_eleven_torsion
    ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) x twoNonzero rootK

end Cryptopals.SchoofPsi11PublishedRootLaw
