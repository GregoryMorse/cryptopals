import GCM65ParametricCallbackTrace65

set_option autoImplicit false

/-! One certified-window trace pays both the oracle's bounded reference
cache and every eligible rank callback. Callback inputs are indexed by
occurrence, so repeated tweaks may carry different knowledge rows. -/
namespace Cryptopals.GCM65ParametricQueryCallbackJoin65

open Cryptopals.GCM64ParametricRecovery
open Cryptopals.GCM65OracleCacheWork65
open Cryptopals.GCM65CallbackWork65
open Cryptopals.GCM65ParametricControllerQueryTrace65
open Cryptopals.GCM65ParametricCallbackTrace65

def callbackBitUnits (choose : WindowChoice)
    (observe : Nat -> Bool) (rows : Nat -> List Nat) : Nat :=
  128 * mapRowXorVisits
    (acceptedTweaks (queryAnswersWith choose observe)) +
  128 * Cryptopals.GCM65RankDescent65.batchVisits
    (callbackChecks choose observe rows)

theorem python_shared_trace_bit_cap (choose : WindowChoice)
    (observe : Nat -> Bool) (rows : Nat -> List Nat)
    (rowBound : forall index row, row ∈ rows index -> row < 2 ^ 128)
    (countBound : forall index, (rows index).length <= 256) :
    initialEffectBitUnits +
      pythonOracleBitUnits (recoveryDeltasWith choose observe) +
      callbackBitUnits choose observe rows <= 1001880811435264 := by
  have oracle := python_parametric_oracle_bit_cap choose observe
  have callback := parametric_callback_xor_bit_cap choose observe rows
    rowBound countBound
  unfold callbackBitUnits
  omega

theorem csharp_shared_trace_bit_cap (choose : WindowChoice)
    (observe : Nat -> Bool) (rows : Nat -> List Nat)
    (rowBound : forall index row, row ∈ rows index -> row < 2 ^ 128)
    (countBound : forall index, (rows index).length <= 256) :
    initialEffectBitUnits +
      csharpOracleBitUnits (recoveryDeltasWith choose observe) +
      callbackBitUnits choose observe rows <= 765425324258560 := by
  have oracle := csharp_parametric_oracle_bit_cap choose observe
  have callback := parametric_callback_xor_bit_cap choose observe rows
    rowBound countBound
  unfold callbackBitUnits
  omega

end Cryptopals.GCM65ParametricQueryCallbackJoin65
