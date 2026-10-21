import QuadraticTwistScalar
import ConcreteChallenge60TwistCount

/-! Full scalar-loop refinement for every point of the published nonsquare
    quadratic twist, including repeated group wraparound and infinity. -/
namespace Cryptopals.ConcreteChallenge60TwistScalar

open Cryptopals.ConcreteCurve
open Cryptopals.MontgomeryLadder
open Cryptopals.QuadraticTwistCount
open Cryptopals.QuadraticTwistLadder
open Cryptopals.QuadraticTwistProjective
open Cryptopals.QuadraticTwistScalar
open Cryptopals.ConcreteChallenge60TwistCount

private abbrev Twist := shortCurve (shortA (178 : F) * 2 ^ 2)
  (shortB (178 : F) * 2 ^ 3)

theorem host_twist_ladder_all_bounded (baseU : F)
    (base : Twist.Point)
    (coordinate : groupU (178 : F) 2 base = some baseU)
    (baseU_nonzero : baseU ≠ 0)
    (scalar width : Nat) (bounded : scalar < 2 ^ width) :
    hostLadderX (534 : F) baseU scalar width =
      (groupU (178 : F) 2 (scalar • base)).getD 0 := by
  have curve_nonsingular : (3 * (178 : F)) ^ 2 ≠ 4 := by decide
  have card_large : 2 < Fintype.card F := by
    rw [ZMod.card]
    decide
  have result := hostLadderX_matches_twist_group
    (178 : F) 2 baseU base (by decide) (by decide)
    baseU_nonzero curve_nonsingular coordinate card_large
    scalar width bounded
  simpa only [published_montgomery_shift] using result

/-- Every coordinate rejected by the base-curve lift test has an actual
    twist-group lift, and the host loop agrees with that group's scalar law
    for every accepted fixed-width scalar. -/
theorem rejected_u_ladder_matches_twist (u : F)
    (no_base : ¬ ∃ y : F, y ^ 2 = rhs 534 u) :
    ∃ base : Twist.Point,
      groupU (178 : F) 2 base = some u ∧
        ∀ (scalar width : Nat), scalar < 2 ^ width →
          hostLadderX (534 : F) u scalar width =
            (groupU (178 : F) 2 (scalar • base)).getD 0 := by
  have u_nonzero : u ≠ 0 := by
    intro zero
    apply no_base
    refine ⟨0, ?_⟩
    simp [zero, rhs]
  obtain ⟨y, equation⟩ :=
    rejected_base_coordinate_lifts_on_twist u no_base
  have point : Twist.Nonsingular (2 * (u + 178)) y := by
    exact Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr equation)
  let base : Twist.Point := .some (2 * (u + 178)) y point
  have coordinate : groupU (178 : F) 2 base = some u := by
    simp only [base, groupU, shortGroupX, Option.map_some,
      Option.some.injEq]
    field_simp [show (2 : F) ≠ 0 by decide]
    ring
  refine ⟨base, coordinate, ?_⟩
  intro scalar width bounded
  exact host_twist_ladder_all_bounded u base coordinate
    u_nonzero scalar width bounded

end Cryptopals.ConcreteChallenge60TwistScalar
