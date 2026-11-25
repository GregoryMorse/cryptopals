import GCM64PackedObservation64
import GCM64FiniteController

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

namespace Cryptopals.GCM64PackedBoolean64

open GF128Rabin GCM64PackedDependency

/-- The host-style finite loop over thirty-two manually packed parity rows. -/
def packedObservation (actual : GF128Bit.Word) (tweak : Nat) : Bool :=
  (List.finRange 32).all (fun output =>
    decide (((GCMLengthExtension.manualPackedDot 2176
      (candidateEquation output actual.toNat) tweak : Nat) : ZMod 2) = 0))

theorem packed_observation_iff (actual : GF128Bit.Word) (tweak : Nat) :
    packedObservation actual tweak = true ↔
      ∀ output : Fin 32,
        ((GCMLengthExtension.manualPackedDot 2176
          (candidateEquation output actual.toNat) tweak : Nat) : ZMod 2) = 0 := by
  unfold packedObservation
  rw [List.all_eq_true]
  constructor
  · intro h output
    simpa only [decide_eq_true_eq] using h output (List.mem_finRange output)
  · intro h output _
    simpa only [decide_eq_true_eq] using h output

/-- The executable finite parity loop satisfies the controller's exact
    mathematical observation law for every nonzero tweak. -/
theorem packed_correct (actual : GF128Bit.Word) :
    GCM64TerminalReadout.Correct actual (packedObservation actual) := by
  intro tweak _
  exact (packed_observation_iff actual tweak).trans
    (GCM64PackedObservation64.packed_effect_iff actual tweak)

/-- The finite controller recovers every word from the computable parity loop. -/
theorem packed_recover_exact (actual : GF128Bit.Word) :
    (GCM64FiniteController.recover (packedObservation actual)).answer = some actual :=
  GCM64FiniteController.recover_correct actual (packedObservation actual)
    (packed_correct actual)

/-- These caps include the terminal probe. -/
theorem packed_recover_resources (actual : GF128Bit.Word) :
    (GCM64FiniteController.recover (packedObservation actual)).queries ≤ 16646018 ∧
      (GCM64FiniteController.recover (packedObservation actual)).rounds ≤ 127 :=
  ⟨GCM64FiniteController.recover_query_cap (packedObservation actual),
    GCM64FiniteController.recover_round_cap (packedObservation actual)⟩

/-- The full finite model has neither a wrong output nor exhaustion. -/
theorem packed_bad_event_empty :
    {actual : GF128Bit.Word |
      (GCM64FiniteController.recover (packedObservation actual)).answer ≠ some actual} = ∅ :=
  GCM64FiniteController.whole_bad_event_empty packedObservation packed_correct

end Cryptopals.GCM64PackedBoolean64
