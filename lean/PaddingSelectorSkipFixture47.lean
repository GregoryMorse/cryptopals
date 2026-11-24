import PaddingPlateauFixture47

set_option autoImplicit false

namespace Cryptopals.PaddingSelectorSkipFixture47
open PaddingIntervals PaddingOracleSourceTrace PaddingSourceController

def fixtureOracle (multiplier : Int) : Bool :=
  decide (512 ≤ (516 * multiplier) % 67591 ∧
    (516 * multiplier) % 67591 < 768)

def firstSelection : PaddingSourceSingle.Search :=
  choose fixtureOracle 67591 256 (initialState 256 1) 131

def firstState : State :=
  nextState (initialState 256 1)
    (selectedStep 67591 256 (initialState 256 1) firstSelection 132)

def secondSelection : PaddingSourceSingle.Search :=
  choose fixtureOracle 67591 256 firstState 1

theorem fixture_modulus : (67591 : Int) = 257 * 263 := by decide

theorem fixture_primes : Nat.Prime 257 ∧ Nat.Prime 263 := by decide +kernel

theorem fixture_width :
    256 * 256 ≤ (67591 : Int) ∧
      (67591 : Int) < 65536 * 256 ∧
        6 * 256 ≤ (67591 : Int) := by decide

theorem fixture_inverse : (516 * 54099 : Int) % 67591 = 1 := by
  decide +kernel

theorem fixture_honest (multiplier : Int) :
    fixtureOracle multiplier = true ↔
      PrefixAccepted (516 * multiplier) 67591 256 := by
  simp [fixtureOracle, PrefixAccepted]

theorem first_selection :
    firstSelection.answer = some 132 ∧ firstSelection.calls = 44 := by
  decide +kernel

theorem first_intervals :
    firstState.intervals = [(516, 517)] ∧
      firstState.previous = some 132 := by
  decide +kernel

theorem second_selection :
    secondSelection.answer = some 394 ∧ secondSelection.calls = 1 := by
  decide +kernel

theorem second_band :
    secondSelection.bands =
      [{first := 394, last := 394, accepted := some 394, quotient := some 3}] := by
  decide +kernel

/-- The actual single-interval selector skips 263 even though it lies between
    the two selected multipliers and the honest oracle accepts it. Thus the
    selected sequence is not a complete increasing enumeration of accepted
    multipliers, even on a valid byte-width, two-prime unit instance. -/
theorem accepted_multiplier_skipped :
    (132 : Int) < 263 ∧ 263 < 394 ∧
      PrefixAccepted (516 * 263) 67591 256 ∧
      (∀ band ∈ secondSelection.bands,
        ¬(band.first ≤ 263 ∧ 263 ≤ band.last)) := by
  refine ⟨by decide, by decide, ?_, ?_⟩
  · simp [PrefixAccepted]
  · rw [second_band]
    intro band member
    simp only [List.mem_singleton] at member
    subst band
    simp

end Cryptopals.PaddingSelectorSkipFixture47
