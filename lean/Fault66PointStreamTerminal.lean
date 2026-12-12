import Fault66CausalScanBridge
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! A complete 123-stage point scan leaves the causal controller inactive:
    either all stages succeeded or one stage exhausted its exact trial tape. -/
namespace Cryptopals.Fault66PointStreamTerminal

open Cryptopals.Fault66CausalScanBridge
open Cryptopals.Fault66CausalPointController
open Cryptopals.Fault66FirstSuccessCost

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem native_point_stream_terminal {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (pointCap : ∀ stage, stage < 123 →
      (points stage).length ≤ attempts)
    (emptyLength : ∀ stage, stage < 123 →
      (scanWithCounts (target stage) (observe stage)
        (points stage)).1 = none →
      (points stage).length = attempts)
    (remaining stage : Nat) (history : List G)
    (stateEq : stateAfter target observe history = (stage, 0))
    (total : stage + remaining = 123) :
    active (stateAfter target observe
      (history ++ nativePointStream points target observe
        remaining stage)) = false := by
  induction remaining generalizing stage history with
  | zero =>
      have stageEq : stage = 123 := by omega
      simp [nativePointStream, stateEq, active, stageEq]
  | succ previous ih =>
      let tape := points stage
      let head := scanWithCounts (target stage) (observe stage) tape
      let current := tape.take head.2.1
      have stageBound : stage < 123 := by omega
      have fits : 0 + tape.length ≤ attempts := by
        simpa [tape] using pointCap stage stageBound
      have afterCurrent :
          stateAfter target observe (history ++ current) =
            match head.1 with
            | none => (stage, tape.length)
            | some _ => (stage + 1, 0) := by
        calc
          stateAfter target observe (history ++ current) =
              current.foldl (advance target observe)
                (stateAfter target observe history) := by
              simp [stateAfter, List.foldl_append]
          _ = _ := by
              rw [stateEq]
              have foldEq := fold_consumed_stage target observe
                stage 0 tape stageBound fits
              simp only [Nat.zero_add] at foldEq
              exact foldEq
      cases found : head.1 with
      | none =>
          have tapeLength : tape.length = attempts :=
            emptyLength stage stageBound (by simpa [head, tape] using found)
          have stopped :
              stateAfter target observe (history ++ current) =
                (stage, attempts) := by
            simpa [found, tapeLength] using afterCurrent
          simp [nativePointStream, tape, head, current, found,
            stopped, active]
      | some bit =>
          have nextState :
              stateAfter target observe (history ++ current) =
                (stage + 1, 0) := by
            simpa [found] using afterCurrent
          have nextTotal : stage + 1 + previous = 123 := by omega
          have tail := ih (stage + 1) (history ++ current)
            nextState nextTotal
          simpa [nativePointStream, tape, head, current, found,
            List.append_assoc] using tail

theorem initial_native_point_stream_terminal {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (pointCap : ∀ stage, stage < 123 →
      (points stage).length ≤ attempts)
    (emptyLength : ∀ stage, stage < 123 →
      (scanWithCounts (target stage) (observe stage)
        (points stage)).1 = none →
      (points stage).length = attempts) :
    nextSlot target observe
      (nativePointStream points target observe 123 0) = none := by
  have stopped := native_point_stream_terminal points target observe
    pointCap emptyLength 123 0 [] rfl (by omega)
  simp only [List.nil_append] at stopped
  simp [nextSlot, stopped]

end Cryptopals.Fault66PointStreamTerminal
