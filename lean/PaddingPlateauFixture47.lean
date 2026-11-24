import PaddingMultiplierProgress47
import Mathlib.Data.Nat.Prime.Basic

set_option autoImplicit false

namespace Cryptopals.PaddingPlateauFixture47

open PaddingIntervals PaddingOracleSourceTrace PaddingSourceController

def fixtureOracle (multiplier : Int) : Bool :=
  decide (512 ≤ (565 * multiplier) % 67591 ∧
    (565 * multiplier) % 67591 < 768)

def firstSelection : PaddingSourceSingle.Search :=
  choose fixtureOracle 67591 256 (initialState 256 1) 273

def firstState : State :=
  nextState (initialState 256 1)
    (selectedStep 67591 256 (initialState 256 1) firstSelection 360)

def secondSelection : PaddingSourceSingle.Search :=
  choose fixtureOracle 67591 256 firstState 359

theorem fixture_modulus : (67591 : Int) = 257 * 263 := by decide

theorem fixture_primes : Nat.Prime 257 ∧ Nat.Prime 263 := by decide +kernel

theorem fixture_width :
    256 * 256 ≤ (67591 : Int) ∧
      (67591 : Int) < 65536 * 256 ∧
        6 * 256 ≤ (67591 : Int) := by decide

theorem fixture_inverse : (565 * 38162 : Int) % 67591 = 1 := by
  decide +kernel

theorem fixture_honest (multiplier : Int) :
    fixtureOracle multiplier = true ↔
      PrefixAccepted (565 * multiplier) 67591 256 := by
  simp [fixtureOracle, PrefixAccepted]

theorem first_selection :
    firstSelection.answer = some 360 ∧ firstSelection.calls = 272 := by
  decide +kernel

theorem first_intervals : firstState.intervals =
    [(565, 565), (753, 753)] := by
  decide +kernel

theorem second_selection :
    secondSelection.answer = some 719 ∧ secondSelection.calls = 359 := by
  decide +kernel

/-- This is an actual selected refinement: multiplier 719 strictly exceeds
    360, yet the two represented candidates are unchanged. -/
theorem second_plateau :
    (selectedStep 67591 256 firstState secondSelection 719).after =
      firstState.intervals := by
  decide +kernel

theorem entry_trace_plateau :
    (enter fixtureOracle 67591 256 632).steps.map
      (fun step => (step.multiplier, step.after)) =
        [(360, [(565, 565), (753, 753)]),
         (719, [(565, 565), (753, 753)])] := by
  decide +kernel

end Cryptopals.PaddingPlateauFixture47
