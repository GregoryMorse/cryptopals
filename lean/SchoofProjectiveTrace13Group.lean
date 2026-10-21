import SchoofProjectiveScanGroup

/-! A reusable one-addition Jacobian path for π²(P) + π(P) = P. -/
namespace Cryptopals.SchoofProjectiveTrace13Group

open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.SchoofProjectiveScanGroup
open Cryptopals.QuadraticTwistCount

theorem checked_path_implies_group_trace
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (p image image2 total : Point K)
    (twoNonzero : (2 : K) ≠ 0)
    (pOnCurve : ∀ _h : p.z ≠ 0,
      (shortCurve a b).Nonsingular (p.x / p.z ^ 2) (p.y / p.z ^ 3))
    (imageOnCurve : ∀ _h : image.z ≠ 0,
      (shortCurve a b).Nonsingular
        (image.x / image.z ^ 2) (image.y / image.z ^ 3))
    (image2OnCurve : ∀ _h : image2.z ≠ 0,
      (shortCurve a b).Nonsingular
        (image2.x / image2.z ^ 2) (image2.y / image2.z ^ 3))
    (eTotal : total = addHost a image image2)
    (scan : samePoint total p) :
    decode a b image imageOnCurve +
      decode a b image2 image2OnCurve =
        decode a b p pOnCurve := by
  have totalOnCurve : ∀ _h : total.z ≠ 0,
      (shortCurve a b).Nonsingular
        (total.x / total.z ^ 2) (total.y / total.z ^ 3) := by
    intro h
    rw [eTotal] at h ⊢
    exact host_add_onCurve a b image image2 twoNonzero
      imageOnCurve image2OnCurve h
  have decoded : decode a b total totalOnCurve =
      decode a b image imageOnCurve +
        decode a b image2 image2OnCurve := by
    simpa only [← eTotal] using
      decode_host_add_eq_group a b image image2 twoNonzero
        imageOnCurve image2OnCurve
  have scanDecoded : decode a b total totalOnCurve =
      decode a b p pOnCurve :=
    (samePoint_iff_decode_eq a b total p
      totalOnCurve pOnCurve).mp scan
  exact decoded.symm.trans scanDecoded

end Cryptopals.SchoofProjectiveTrace13Group
