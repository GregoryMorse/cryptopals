import SchoofPsi11Iff
import SchoofPsi11ClassicalFinal

/-! Base-field root-set membership for every published geometric
    eleven-torsion point. -/
namespace Cryptopals.SchoofPsi11PublishedVanishing

open Cryptopals.SchoofPsi7PublishedData
open Cryptopals.SchoofTorsionFibers
open Polynomial

theorem published_eleven_torsion_vanishes
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point)
    (pointNonzero : point ≠ 0) (torsion : 11 • point = 0) :
    xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point ∈
      ((Cryptopals.SchoofTorsionRing.shortCurve
        (-95051 : ZMod field) (11279326 : ZMod field)).preΨ
          (11 : ℤ)).rootSet K := by
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  let base := Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)
  let hom := algebraMap (ZMod field) K
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne twoBase
    simpa only [map_ofNat, map_zero] using mapped
  have elevenBase : (11 : ZMod field) ≠ 0 := by decide
  have baseNonzero : base.preΨ (11 : ℤ) ≠ 0 :=
    base.preΨ_ne_zero (by exact_mod_cast elevenBase)
  have ha : hom (-95051 : ZMod field) = a := by
    have hn : hom (95051 : ZMod field) = (95051 : K) :=
      map_natCast hom 95051
    simp only [a, map_neg, hn, Int.cast_neg]
    norm_num
  have hb : hom (11279326 : ZMod field) = b :=
    map_intCast hom (11279326 : ℤ)
  have curveMap : base.map hom =
      Cryptopals.SchoofTorsionRing.shortCurve a b := by
    ext <;> simp [base, Cryptopals.SchoofTorsionRing.shortCurve, ha, hb]
  have psiMap : (base.preΨ (11 : ℤ)).map hom =
      (Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (11 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  cases point with
  | zero => exact False.elim (pointNonzero rfl)
  | some x y onCurve =>
      have root :=
        Cryptopals.SchoofPsi11Converse.eleven_torsion_implies_psi11_root
          a b x y onCurve twoNonzero torsion
      change x ∈ (base.preΨ (11 : ℤ)).rootSet K
      apply (Polynomial.mem_rootSet_of_ne baseNonzero).mpr
      change (base.preΨ (11 : ℤ)).eval₂ hom x = 0
      rw [← Polynomial.eval_map, psiMap]
      exact root

end Cryptopals.SchoofPsi11PublishedVanishing
