import TwistUnsignedOracle
import ConcreteChallenge60TwistScalar
import Reliability

namespace Cryptopals.ConcreteChallenge60TwistOracle

open Cryptopals.ConcreteCurve
open Cryptopals.MontgomeryLadder
open Cryptopals.QuadraticTwistCount
open Cryptopals.QuadraticTwistLadder
open Cryptopals.QuadraticTwistProjective
open Cryptopals.ConcreteChallenge60TwistScalar
open Cryptopals.TwistUnsignedOracle

private abbrev Twist := shortCurve (shortA (178 : F) * 2 ^ 2)
  (shortB (178 : F) * 2 ^ 3)

variable {Tag : Type*} [DecidableEq Tag]

/-- Seven half-order scans plus the global-sign and final-sign comparisons
    make at most this many incorrect 256-bit tag comparisons. This arithmetic
    does not prove HMAC behaves as an independent uniform random function. -/
theorem wrong_tag_comparisons :
    11 / 2 + 107 / 2 + 197 / 2 + 1621 / 2 + 105143 / 2 +
      405373 / 2 + 2323367 / 2 + 128 + 2 = 1418036 := by
  decide

theorem conditional_uniform_tag_collision_budget :
    Cryptopals.Reliability.MeetsUnionBound 1418036 1 (2 ^ 256) 1 128 := by
  unfold Cryptopals.Reliability.MeetsUnionBound
  decide

def pointTag (tag : F → Tag) (point : Twist.Point) : Tag :=
  tag ((groupU (178 : F) 2 point).getD 0)

def hostScan (baseU : F) (order secret width : Nat)
    (tag : F → Tag) : Option Nat :=
  (List.range (order / 2 + 1)).find? (fun guess =>
    decide (tag (hostLadderX (534 : F) baseU guess width) =
      tag (hostLadderX (534 : F) baseU secret width)))

theorem hostScan_eq_groupScan (baseU : F) (base : Twist.Point)
    (coordinate : groupU (178 : F) 2 base = some baseU)
    (baseU_nonzero : baseU ≠ 0)
    (order secret width : Nat) (tag : F → Tag)
    (scanWithin : order / 2 + 1 ≤ 2 ^ width)
    (secretWithin : secret < 2 ^ width) :
    hostScan baseU order secret width tag =
      scanUnsigned base order (pointTag tag) secret := by
  unfold hostScan scanUnsigned
  apply List.find?_congr
  intro guess member
  have guessWithin : guess < order / 2 + 1 := List.mem_range.mp member
  have guessBounded : guess < 2 ^ width := by omega
  rw [host_twist_ladder_all_bounded baseU base coordinate
    baseU_nonzero guess width guessBounded,
    host_twist_ladder_all_bounded baseU base coordinate
      baseU_nonzero secret width secretWithin]
  rfl

/-- The x-only host ladder plus a finite first-match scan recovers the
    unsigned subgroup residue. The only oracle assumption is tag separation
    between distinct tested signed-residue classes. -/
theorem hostScan_recovers_unsigned (baseU : F) (base : Twist.Point)
    (coordinate : groupU (178 : F) 2 base = some baseU)
    (baseU_nonzero : baseU ≠ 0)
    (order secret width : Nat) (tag : F → Tag)
    (positive : 0 < order) (baseOrder : addOrderOf base = order)
    (scanWithin : order / 2 + 1 ≤ 2 ^ width)
    (secretWithin : secret < 2 ^ width)
    (noSpurious : ∀ guess, guess < order / 2 + 1 →
      pointTag tag (guess • base) = pointTag tag (secret • base) →
        guess = secret % order ∨ guess = order - secret % order) :
    hostScan baseU order secret width tag =
      some (unsignedResidue order secret) := by
  rw [hostScan_eq_groupScan baseU base coordinate baseU_nonzero
    order secret width tag scanWithin secretWithin]
  apply scan_recovers_unsigned base order secret (pointTag tag)
    positive baseOrder
  · intro point
    simp only [pointTag, groupU_neg]
  · exact noSpurious

theorem hostScan_recovers_unsigned_of_point_separation
    (baseU : F) (base : Twist.Point)
    (coordinate : groupU (178 : F) 2 base = some baseU)
    (baseU_nonzero : baseU ≠ 0)
    (order secret width : Nat) (tag : F → Tag)
    (positive : 0 < order) (baseOrder : addOrderOf base = order)
    (scanWithin : order / 2 + 1 ≤ 2 ^ width)
    (secretWithin : secret < 2 ^ width)
    (separates : ∀ a b, a < order → b < order →
      pointTag tag (a • base) = pointTag tag (b • base) →
        a • base = b • base ∨ a • base = -(b • base)) :
    hostScan baseU order secret width tag =
      some (unsignedResidue order secret) := by
  rw [hostScan_eq_groupScan baseU base coordinate baseU_nonzero
    order secret width tag scanWithin secretWithin]
  apply scan_recovers_unsigned_of_point_separation base order secret
    (pointTag tag) positive baseOrder
  · intro point
    simp only [pointTag, groupU_neg]
  · exact separates

end Cryptopals.ConcreteChallenge60TwistOracle
