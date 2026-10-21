import SchoofPsi19NineGroup
import SchoofPsi19NineFractionMeaning

/-! The classical ninth division-polynomial fraction is the x-coordinate
of the actual ninth group multiple at every Ψ₁₉ root. -/
namespace Cryptopals.SchoofPsi19NineMeaning

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

set_option maxHeartbeats 0

theorem ninth_classical_x_at_root
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (yNonzero : y ≠ 0)
    (root : (W.preΨ (19 : ℤ)).eval₂ hom x = 0)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    xCoord (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))
      (9 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      (W.Φ (9 : ℤ)).eval₂ hom x /
        (W.ΨSq (9 : ℤ)).eval₂ hom x ∧
    9 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 := by
  have source :=
    Cryptopals.SchoofPsi19NineGroup.ninth_source_data_at_root
      hom x y onCurve twoNonzero yNonzero root curve
  have fraction :=
    Cryptopals.SchoofPsi19NineFractionMeaning.source_ninth_classical_fraction_at_root
      hom x y curve root twoNonzero yNonzero
  exact ⟨source.1.trans fraction, source.2.2.1⟩

end Cryptopals.SchoofPsi19NineMeaning
