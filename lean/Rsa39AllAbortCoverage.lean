import Rsa39PhaseShape
import Rsa39RecheckAbort
import Rsa39CompositeRun

/-!
All actual outer aborts, including aborts during either prime search, are
covered by a visited bounded-sampler fault or the shared composite event.
The attribution is to an actual earlier source step, not to a latent table.
-/

namespace Cryptopals.Rsa39AllAbortCoverage

open Cryptopals.Rsa39PhaseShape
open Cryptopals.Rsa39RecheckAbort
open Cryptopals.Rsa39CompositeRun
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39ExecutionOrder

set_option exponentiation.threshold 1000000
set_option maxRecDepth 10000

private theorem some_abort_cause (passes : Nat → Nat → Bool) (phase : KeyPhase)
    (value : Nat) (hShape : KeyCounterShape phase)
    (hAbort : keyPhaseStep passes phase (some value) = .aborted) :
    phase = .aborted ∨ IsRecheck phase := by
  cases phase with
  | first round prime =>
      have hNot : prime ≠ .aborted := by intro h; subst prime; exact hShape
      have hNext := primePhaseStep_some_ne_aborted passes prime value hNot
      cases hStep : primePhaseStep passes prime (some value) with
      | candidate trial => simp only [keyPhaseStep, hStep, reduceCtorEq] at hAbort
      | witness trial word passed => simp only [keyPhaseStep, hStep, reduceCtorEq] at hAbort
      | found word => simp only [keyPhaseStep, hStep, reduceCtorEq] at hAbort
      | aborted => exact False.elim (hNext hStep)
  | second round firstWord prime =>
      have hNot : prime ≠ .aborted := by intro h; subst prime; exact hShape
      have hNext := primePhaseStep_some_ne_aborted passes prime value hNot
      cases hStep : primePhaseStep passes prime (some value) with
      | candidate trial => simp only [keyPhaseStep, hStep, reduceCtorEq] at hAbort
      | witness trial word passed => simp only [keyPhaseStep, hStep, reduceCtorEq] at hAbort
      | found word =>
          simp only [keyPhaseStep, hStep] at hAbort
          split_ifs at hAbort
      | aborted => exact False.elim (hNext hStep)
  | recheckFirst round firstWord secondWord used =>
      exact Or.inr ⟨round, firstWord, secondWord, used, Or.inl rfl⟩
  | recheckSecond round firstWord secondWord used =>
      exact Or.inr ⟨round, firstWord, secondWord, used, Or.inr rfl⟩
  | found firstWord secondWord => cases hAbort
  | aborted => exact Or.inl rfl

theorem source_abort_covered {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps : Nat) (hAbort : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers = .aborted) :
    EverCompositeRun bytes ω ∨ observedSamplerFault witnessPass bytes ω := by
  induction steps with
  | zero =>
      simp [runStateAt, stateAt, sourceStart, keyPhaseAt] at hAbort
  | succ steps ih =>
      let state := runStateAt witnessPass (fun index => bytes index ω) steps
      change keyPhaseAt witnessPass
        (advance (chooseKey witnessPass) (fun index => bytes index ω) state).answers = .aborted at hAbort
      cases hTag : tagKey witnessPass state with
      | none =>
          have hChoose : chooseKey witnessPass state = none := by simp [chooseKey, hTag]
          exact ih (by simpa only [advance, hChoose] using hAbort)
      | some call =>
          have hChoose : chooseKey witnessPass state = some call.2 := by simp [chooseKey, hTag]
          cases hSample : (sampleLoop call.2.bound call.2.width
              (fun index => bytes index ω) 256 state.cursor).1 with
          | none =>
              exact Or.inr (source_sampler_none_observed bytes ω steps
                ⟨call.1, call.2, hTag, hSample⟩)
          | some value =>
              have hStep : keyPhaseStep witnessPass (keyPhaseAt witnessPass state.answers)
                  (some value) = .aborted := by
                simpa only [advance, hChoose, keyPhaseAt_append, hSample] using hAbort
              rcases some_abort_cause witnessPass _ value
                  (keyCounterShape_keyPhaseAt witnessPass state.answers) hStep with hPrior | hRecheck
              · exact ih hPrior
              · rcases recheck_abort_covered bytes ω ⟨steps, hRecheck, hAbort⟩ with hComposite | hFault
                · exact Or.inl (retained_composite_has_run bytes ω hComposite)
                · exact Or.inr hFault

end Cryptopals.Rsa39AllAbortCoverage
