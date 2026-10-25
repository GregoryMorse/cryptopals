import ProjectiveIntegerLadder
import ConcreteChallenge60ScalarGeometry
import ConcreteChallenge60TwistScalar

set_option autoImplicit false

/-! Instantiate integer-state refinement with the existing, fully proved
base-group and twist-group geometry. All accepted scalar values and raw
integer coordinates are covered; these are arithmetic theorems only. -/
namespace Cryptopals.ConcreteProjectiveIntegerLadder

open Cryptopals.ProjectiveIntegerLadder
open Cryptopals.ConcreteCurve
open Cryptopals.MontgomeryLadder
open Cryptopals.QuadraticTwistCount
open Cryptopals.QuadraticTwistLadder
open Cryptopals.QuadraticTwistProjective

private abbrev p : Nat := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime p) := ⟨PrattField.published_field_prime_literal⟩
private abbrev Twist := shortCurve (shortA (178 : F) * 2 ^ 2) (shortB (178 : F) * 2 ^ 3)

theorem published_width : p.size = 128 := by decide

theorem base_scalar_field (scalar width : Nat) (bounded : scalar < 2 ^ width) :
    (ladder p 534 4 scalar width : F) =
      (groupX (534 : F) (scalar • ConcreteChallenge60Sign.publishedMontgomeryBase)).getD 0 := by
  calc
    _ = hostLadderX (534 : F) 4 scalar width := by
      convert ladder_field p 534 4 scalar width using 1 <;> norm_num [p, ConcreteCurve.F] <;> rfl
    _ = _ := ConcreteChallenge60ScalarGeometry.hostLadderX_all_bounded scalar width bounded

theorem base_scalar_value (scalar width : Nat) (bounded : scalar < 2 ^ width) :
    ladder p 534 4 scalar width =
      ((groupX (534 : F) (scalar • ConcreteChallenge60Sign.publishedMontgomeryBase)).getD 0).val := by
  calc
    _ = (hostLadderX (534 : F) 4 scalar width).val := by
      convert ladder_value p 534 4 scalar width using 1
      norm_num [p, ConcreteCurve.F]
      rfl
    _ = _ := congrArg ZMod.val (ConcreteChallenge60ScalarGeometry.hostLadderX_all_bounded scalar width bounded)

theorem checked_base_scalar (scalar : Nat) (bounded : scalar < 2 ^ 128) :
    checkedLadder p 534 4 scalar =
      .ok (((groupX (534 : F) (scalar • ConcreteChallenge60Sign.publishedMontgomeryBase)).getD 0).val) := by
  rw [checked_natural p 534 4 scalar (by simpa only [published_width] using bounded), published_width,
    base_scalar_value scalar 128 bounded]

theorem twist_scalar_field (u : Int) (noBase : ¬ ∃ y : F, y ^ 2 = rhs 534 (u : F)) :
    ∃ base : Twist.Point, groupU (178 : F) 2 base = some (u : F) ∧
      ∀ scalar width : Nat, scalar < 2 ^ width →
        (ladder p 534 u scalar width : F) = (groupU (178 : F) 2 (scalar • base)).getD 0 := by
  obtain ⟨base, coordinate, geometry⟩ :=
    ConcreteChallenge60TwistScalar.rejected_u_ladder_matches_twist (u : F) noBase
  refine ⟨base, coordinate, ?_⟩
  intro scalar width bounded
  calc
    _ = hostLadderX (534 : F) (u : F) scalar width := by
      convert ladder_field p 534 u scalar width using 1 <;> norm_num [p, ConcreteCurve.F] <;> rfl
    _ = _ := geometry scalar width bounded

end Cryptopals.ConcreteProjectiveIntegerLadder
