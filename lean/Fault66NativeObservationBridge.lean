import Fault66Classifier
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Source-shaped early-return versions of the Python/C# prefix walk,
classifier and victim observation. Equality holds for every group, fault
predicate, point and bit list; fixed SHA and concrete EC arithmetic remain
separate source correspondences. -/
namespace Cryptopals.Fault66NativeObservationBridge

open Cryptopals.FaultOracle

def checkedAdvance {G : Type} [AddCommGroup G]
    (fault : G → G → Bool) (base : G) : G → List Bool → Option G
  | accumulator, [] => some accumulator
  | accumulator, bit :: rest =>
      if fault accumulator accumulator then none
      else
        let doubled := accumulator + accumulator
        if bit && fault doubled base then none
        else checkedAdvance fault base
          (doubled + if bit then base else 0) rest

theorem checked_advance_eq_oracle {G : Type} [AddCommGroup G]
    (fault : G → G → Bool) (base accumulator : G)
    (bits : List Bool) :
    checkedAdvance fault base accumulator bits =
      if oracle fault base accumulator bits then
        some (afterPrefix base accumulator bits) else none := by
  induction bits generalizing accumulator with
  | nil => simp [checkedAdvance, oracle, afterPrefix]
  | cons bit rest ih =>
      cases doubledFault : fault accumulator accumulator <;>
      cases bit <;>
      cases additionFault : fault (accumulator + accumulator) base <;>
        simp [checkedAdvance, oracle, afterPrefix, advance,
          doubledFault, additionFault, ih]

def victimObserved {G : Type} [AddCommGroup G]
    (fault : G → G → Bool) (point : G) (bits : List Bool) : Bool :=
  (checkedAdvance fault point point bits).isSome

theorem victim_observed_eq_oracle {G : Type} [AddCommGroup G]
    (fault : G → G → Bool) (point : G) (bits : List Bool) :
    victimObserved fault point bits = oracle fault point point bits := by
  rw [victimObserved, checked_advance_eq_oracle]
  cases oracle fault point point bits <;> rfl

def checkedClassify {G : Type} [AddCommGroup G]
    (fault : G → G → Bool) (point : G) (known : List Bool) :
    Option Bool :=
  match checkedAdvance fault point point known with
  | none => none
  | some accumulator =>
      if fault accumulator accumulator then none
      else
        let doubled := accumulator + accumulator
        if fault doubled point then none
        else
          let one := doubled + point
          let zeroFault := fault doubled doubled
          let oneFault := fault one one
          if zeroFault == oneFault then none else some (!zeroFault)

theorem checked_classify_eq_classify {G : Type} [AddCommGroup G]
    (fault : G → G → Bool) (point : G) (known : List Bool) :
    checkedClassify fault point known = classify fault point known := by
  simp only [checkedClassify, checked_advance_eq_oracle]
  cases clear : oracle fault point point known <;>
    simp [classify, clear, advance]

def checkedStageTarget {Ω G : Type} [AddCommGroup G]
    (fault : Ω → G → G → Bool) (known : Nat → List Bool)
    (run : Ω) (stage : Nat) (point : G) : Option Bool :=
  if stage < 123 then checkedClassify (fault run) point (known stage)
  else none

theorem checked_stage_target_eq {Ω G : Type} [AddCommGroup G]
    (fault : Ω → G → G → Bool) (known : Nat → List Bool)
    (run : Ω) (stage : Nat) (point : G) :
    checkedStageTarget fault known run stage point =
      (if stage < 123 then classify (fault run) point (known stage)
        else none) := by
  simp only [checkedStageTarget, checked_classify_eq_classify]

def checkedStageObserve {Ω G : Type} [AddCommGroup G]
    (fault : Ω → G → G → Bool) (fullBits : List Bool)
    (run : Ω) (stage : Nat) (point : G) : Bool :=
  if stage < 123 then victimObserved (fault run) point fullBits
  else false

theorem checked_stage_observe_eq {Ω G : Type} [AddCommGroup G]
    (fault : Ω → G → G → Bool) (fullBits : List Bool)
    (run : Ω) (stage : Nat) (point : G) :
    checkedStageObserve fault fullBits run stage point =
      (if stage < 123 then oracle (fault run) point point fullBits
        else false) := by
  simp only [checkedStageObserve, victim_observed_eq_oracle]

end Cryptopals.Fault66NativeObservationBridge
