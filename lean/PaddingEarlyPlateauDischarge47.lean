import PaddingPublicEarlyController47
import PaddingLinearSelectorFamily47

set_option autoImplicit false
set_option Elab.async false

/-! The known two-candidate long plateau is not a lower bound for the early
    public-check route: that route exits before making a further oracle call. -/
namespace Cryptopals.PaddingEarlyPlateauDischarge47

open Cryptopals.PaddingIntervals
open Cryptopals.PaddingSourceController
open Cryptopals.PaddingPublicIntervalReadout47
open Cryptopals.PaddingPublicEarlyController47
open Cryptopals.PaddingLinearSelectorFamily47

theorem pair_state_has_two_candidates (b previous : Int) :
    intervalTotal (pairState b previous).intervals = 2 := by
  simp [pairState, intervalTotal, intervalCard]

theorem pair_state_has_no_singleton_readout (b previous : Int) :
    readout (pairState b previous).intervals = none := by
  simp [pairState, readout]

theorem pair_state_early_controller_uses_no_oracle_calls
    (oracle : Int → Bool) (modulus exponent ciphertext : Nat)
    (b previous : Int) (fuel : Nat) :
    (runPublic oracle modulus exponent ciphertext b
      (pairState b previous) fuel).calls = 0 := by
  apply small_stops_without_queries
  · exact pair_state_has_no_singleton_readout b previous
  · rw [pair_state_has_two_candidates]
    decide

end Cryptopals.PaddingEarlyPlateauDischarge47
