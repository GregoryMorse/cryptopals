import Rsa39KeyController

/-!
Counter and terminal-shape invariants of the source key controller.
They hold for arbitrary answers and arbitrary witness verdicts: the outer
controller never retains a nested prime terminal, and all live witness
and recheck counters are strictly below eighty.
-/

namespace Cryptopals.Rsa39PhaseShape

open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeController

set_option exponentiation.threshold 1000000
set_option maxRecDepth 10000

def PrimeCounterShape : PrimePhase → Prop
  | .candidate _ => True
  | .witness _ _ passed => passed < 80
  | _ => False

private def PrimeNextShape : PrimePhase → Prop
  | .witness _ _ passed => passed < 80
  | _ => True

private theorem primeCounterShape_step (passes : Nat → Nat → Bool)
    (phase : PrimePhase) (result : Option Nat) (hShape : PrimeCounterShape phase) :
    PrimeNextShape (primePhaseStep passes phase result) := by
  cases phase with
  | candidate trial =>
      cases result with
      | none => trivial
      | some word =>
          simp only [primePhaseStep]
          split_ifs <;> simp [PrimeNextShape]
  | witness trial word passed =>
      change passed < 80 at hShape
      cases result with
      | none => trivial
      | some value =>
          simp only [primePhaseStep]
          split_ifs <;> simp_all only [PrimeNextShape]
          all_goals omega
  | found word => exact False.elim hShape
  | aborted => exact False.elim hShape

def KeyCounterShape : KeyPhase → Prop
  | .first _ prime => PrimeCounterShape prime
  | .second _ _ prime => PrimeCounterShape prime
  | .recheckFirst _ _ _ used => used < 80
  | .recheckSecond _ _ _ used => used < 80
  | _ => True

theorem keyCounterShape_step (passes : Nat → Nat → Bool)
    (phase : KeyPhase) (result : Option Nat) (hShape : KeyCounterShape phase) :
    KeyCounterShape (keyPhaseStep passes phase result) := by
  cases phase with
  | first round prime =>
      have hNext := primeCounterShape_step passes prime result hShape
      cases hStep : primePhaseStep passes prime result with
      | candidate trial => simp [keyPhaseStep, hStep, KeyCounterShape, PrimeCounterShape]
      | witness trial word passed =>
          simpa only [keyPhaseStep, hStep, KeyCounterShape, PrimeCounterShape, PrimeNextShape] using hNext
      | found word => simp [keyPhaseStep, hStep, KeyCounterShape, PrimeCounterShape]
      | aborted => simp only [keyPhaseStep, hStep, KeyCounterShape]
  | second round firstWord prime =>
      have hNext := primeCounterShape_step passes prime result hShape
      cases hStep : primePhaseStep passes prime result with
      | candidate trial => simp [keyPhaseStep, hStep, KeyCounterShape, PrimeCounterShape]
      | witness trial word passed =>
          simpa only [keyPhaseStep, hStep, KeyCounterShape, PrimeCounterShape, PrimeNextShape] using hNext
      | found word =>
          simp only [keyPhaseStep, hStep]
          split_ifs <;> norm_num only [KeyCounterShape, PrimeCounterShape]
      | aborted => simp only [keyPhaseStep, hStep, KeyCounterShape]
  | recheckFirst round firstWord secondWord used =>
      change used < 80 at hShape
      cases result with
      | none => trivial
      | some value =>
          simp only [keyPhaseStep]
          split_ifs <;> simp_all only [KeyCounterShape]
          all_goals omega
  | recheckSecond round firstWord secondWord used =>
      change used < 80 at hShape
      cases result with
      | none => trivial
      | some value =>
          simp only [keyPhaseStep]
          split_ifs <;> simp_all only [KeyCounterShape]
          all_goals omega
  | found firstWord secondWord => trivial
  | aborted => trivial

private theorem keyCounterShape_fold (passes : Nat → Nat → Bool)
    (answers : List (Option Nat)) (phase : KeyPhase) (hShape : KeyCounterShape phase) :
    KeyCounterShape (answers.foldl (keyPhaseStep passes) phase) := by
  induction answers generalizing phase with
  | nil => exact hShape
  | cons result rest ih => exact ih _ (keyCounterShape_step passes phase result hShape)

theorem keyCounterShape_keyPhaseAt (passes : Nat → Nat → Bool)
    (answers : List (Option Nat)) : KeyCounterShape (keyPhaseAt passes answers) :=
  keyCounterShape_fold passes answers (.first 0 (.candidate 0)) trivial

end Cryptopals.Rsa39PhaseShape
