import Fault66NativeObservationBridge
import Fault66ConcreteObservationLaw

set_option autoImplicit false
set_option Elab.async false

/-! Match the source-shaped early-return classifier and victim to the exact
stage functions used in Challenge 66's whole-result probability theorem. -/
namespace Cryptopals.Fault66NativeConcreteObservationBridge

open Cryptopals.Fault66NativeObservationBridge
open Cryptopals.Fault66ConcreteObservationLaw

theorem checked_target_eq_stage_target {Ω G : Type} [AddCommGroup G]
    (fault : Ω → G → G → Bool) (known : Nat → List Bool)
    (run : Ω) (stage : Nat) (point : G) :
    checkedStageTarget fault known run stage point =
      stageTarget fault known run stage point := by
  rw [checked_stage_target_eq]
  rfl

theorem checked_observe_eq_stage_observe {Ω G : Type} [AddCommGroup G]
    (fault : Ω → G → G → Bool) (fullBits : List Bool)
    (run : Ω) (stage : Nat) (point : G) :
    checkedStageObserve fault fullBits run stage point =
      stageObserve fault fullBits run stage point := by
  rw [checked_stage_observe_eq]
  rfl

end Cryptopals.Fault66NativeConcreteObservationBridge
