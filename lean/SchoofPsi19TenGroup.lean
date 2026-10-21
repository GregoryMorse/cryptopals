import SchoofPsi19TenZ

/-! The finite unreduced source path (8P + P) + P is the genuine tenth
group multiple at every Ψ₁₉ root. The classical x-fraction is separate. -/
namespace Cryptopals.SchoofPsi19TenGroup

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveScale
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofTorsionFibers
open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

set_option maxHeartbeats 0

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
    let raw9 := sourceAddDistinct origin (sourceDouble curveA four)
    let raw10 := denotePoint hom x y (sourceAddDistinct origin raw9)
    xCoord (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))
      (10 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      raw10.x / raw10.z ^ 2 ∧
    10 • WeierstrassCurve.Affine.Point.some x y onCurve ≠ 0 := by
  let a := hom (-95051 : ZMod field)
  let b := hom (11279326 : ZMod field)
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  let q := affineCertified a b x y onCurve
  let raw9 := sourceAddDistinct origin (sourceDouble curveA four)
  let raw10 := denotePoint hom x y (sourceAddDistinct origin raw9)
  obtain ⟨_, _, _, q9, q9raw, d9⟩ :=
    Cryptopals.SchoofPsi19NineGroup.ninth_source_data_at_root
      hom x y onCurve twoNonzero yNonzero root curve
  let q10 := add twoNonzero q q9
  have z10 : raw10.z ≠ 0 :=
    Cryptopals.SchoofPsi19TenZ.source_tenth_z_nonzero_at_root
      hom x y curve twoNonzero yNonzero root
  have q0raw : q.raw = denotePoint hom x y origin := by
    change (⟨x, y, 1⟩ : Point K) = denotePoint hom x y origin
    exact (Cryptopals.SchoofPsi13SourcePointBridge.origin_at_root
      hom x y).symm
  have q10raw : q10.raw = raw10 := by
    change addHost a q.raw q9.raw = _
    rw [q0raw, q9raw]
    exact (Cryptopals.SchoofPsi13RawScalarHost.checked_add_is_host
      hom x y curve origin raw9 (sourceAddDistinct origin raw9)
      rfl z10).symm
  have d10 : decoded q10 = 10 • P := by
    rw [show q10 = add twoNonzero q q9 by rfl,
      decoded_add, decoded_affineCertified, d9]
    simp only [show 10 = 1 + 9 by decide, add_nsmul, one_nsmul]
    rfl
  have x10 : xCoord a b (decoded q10) =
      q10.raw.x / q10.raw.z ^ 2 := by
    simp only [xCoord, pointX, decoded, groupAffine_decode]
    simp [affine, show q10.raw.z ≠ 0 by rw [q10raw]; exact z10]
  have finite10 : q10.raw.z ≠ 0 := by rw [q10raw]; exact z10
  have nonzero10 : decoded q10 ≠ 0 := by
    simp [decoded, decode, finite10]
  constructor
  · rw [← d10, x10, q10raw]
  · exact d10 ▸ nonzero10

end Cryptopals.SchoofPsi19TenGroup
