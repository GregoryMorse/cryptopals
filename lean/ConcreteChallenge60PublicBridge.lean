import ConcreteChallenge60Ladder
import ConcreteChallenge60PublicPoint
import ConcreteChallenge60ScalarGeometry

/-! Two independent kernel-checked routes to the published public coordinate:
    the projective Montgomery loop and Mathlib's affine group arithmetic. -/
namespace Cryptopals.ConcreteChallenge60PublicBridge

open Cryptopals.ConcreteCurve Cryptopals.MontgomeryLadder
open Cryptopals.ConcreteChallenge60Sign

private def publicU : F := 33407133942594385279496758289641340882

theorem published_group_x :
    groupX (534 : F) (21483256643308447154063720556140949517 • publishedMontgomeryBase) = some publicU := by
  have shifted := published_scalar_x_shift 21483256643308447154063720556140949517
  rw [Cryptopals.ConcreteChallenge60PublicPoint.published_public_xRep] at shifted
  generalize hp : 21483256643308447154063720556140949517 •
    publishedMontgomeryBase = P at shifted ⊢
  cases P with
  | zero =>
      have coordinate := congrFun shifted 1
      norm_num [WeierstrassCurve.Affine.Point.xRep] at coordinate
  | some u y proof =>
      have coordinate := congrFun shifted 0
      simp [WeierstrassCurve.Affine.Point.xRep] at coordinate
      have u_eq : u = publicU := by
        dsimp [publicU]
        linear_combination -coordinate
      simp [groupX, u_eq]

theorem published_ladder_matches_group :
    hostLadderX (534 : F) 4 21483256643308447154063720556140949517 128 =
      (groupX (534 : F) (21483256643308447154063720556140949517 • publishedMontgomeryBase)).getD 0 := by
  exact Cryptopals.ConcreteChallenge60ScalarGeometry.published_ladder_matches_group_from_invariant

end Cryptopals.ConcreteChallenge60PublicBridge
