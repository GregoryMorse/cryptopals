import SchoofPsi19SixRoot
import SchoofPsi19TenAltGroup

/-! The compact source gives actual 10P at every classical Ψ₁₉ root. -/
namespace Cryptopals.SchoofPsi19TenAltMeaning

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (two four)
open Cryptopals.SchoofTorsionFibers
open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem tenth_source_data_at_root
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
    let raw10 := denotePoint hom x y
      (sourceAddDistinct two (sourceDouble curveA four))
    xCoord (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))
      (10 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      raw10.x / raw10.z ^ 2 ∧
    10 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 :=
  Cryptopals.SchoofPsi19TenAltGroup.tenth_source_data_at_root
    hom x y onCurve twoNonzero yNonzero root
    (Cryptopals.SchoofPsi19SixRoot.six_nonzero_at_root hom x root)
    curve

end Cryptopals.SchoofPsi19TenAltMeaning
