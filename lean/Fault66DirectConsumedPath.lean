import Fault66DirectRecordedPath

set_option autoImplicit false
set_option Elab.async false

/-! A realized source trace covers only candidates actually consumed by the
bounded host. No deterministic SHA function is required to realize all
hypothetical indices in the finite choice space. -/
namespace Cryptopals.Fault66DirectConsumedPath

open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectRecordedPath
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.FaultOracle

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point

def RecordedRealization (frames : List Nat → SourceFrame)
    (pointOf : List Nat → Nat → Point)
    (fault : Point → Point → Bool) :
    Nat → List Nat → List Nat → Prop
  | 0, _, path => path = []
  | _ + 1, _, [] => False
  | remaining + 1, history, index :: rest =>
      ∃ inRange : index < choices frames history,
        ChoiceRealization (frames history) ⟨index, inRange⟩
          (pointOf history index) fault ∧
        RecordedRealization frames pointOf fault remaining
          (history ++ [index]) rest

theorem recorded_realization_bounded
    (frames : List Nat → SourceFrame)
    (pointOf : List Nat → Nat → Point)
    (fault : Point → Point → Bool)
    (remaining : Nat) (history path : List Nat)
    (realized : RecordedRealization frames pointOf fault
      remaining history path) :
    BoundedPath (choices frames) remaining history path := by
  induction remaining generalizing history path with
  | zero => exact realized
  | succ previous ih =>
      cases path with
      | nil => exact False.elim realized
      | cons index rest =>
          obtain ⟨inRange, _, tail⟩ := realized
          exact ⟨inRange, ih (history ++ [index]) rest tail⟩

theorem recorded_realization_good
    (frames : List Nat → SourceFrame)
    (pointOf : List Nat → Nat → Point)
    (fault : Point → Point → Bool)
    (known full : List Bool)
    (knownEq : ∀ history, (frames history).known = known)
    (fullEq : ∀ history, fullBits (frames history) = full)
    (remaining : Nat) (history path : List Nat)
    (realized : RecordedRealization frames pointOf fault
      remaining history path) :
    RecordedGood (keep frames) pointOf
      (fun point => classify fault point known)
      (fun point => oracle fault point point full)
      remaining history path := by
  induction remaining generalizing history path with
  | zero => trivial
  | succ previous ih =>
      cases path with
      | nil => exact False.elim realized
      | cons index rest =>
          obtain ⟨inRange, choiceRealized, tail⟩ := realized
          constructor
          · intro stopped
            have stop : sourceKeep (frames history)
                ⟨index, inRange⟩ = false := by
              simpa only [keep, dite_eq_left inRange] using stopped
            have accepted := realized_stop_is_accepted
              (frames history) ⟨index, inRange⟩
              (pointOf history index) fault choiceRealized stop
            exact ⟨(frames history).targeted,
              by simpa only [knownEq history] using accepted.1,
              by simpa only [fullEq history] using accepted.2⟩
          · exact ih (history ++ [index]) rest tail

theorem empty_scan_is_direct_valid_path
    (frames : List Nat → SourceFrame)
    (pointOf : List Nat → Nat → Point)
    (points : List Point)
    (fault : Point → Point → Bool)
    (known full : List Bool) (trace : List Nat)
    (knownEq : ∀ history, (frames history).known = known)
    (fullEq : ∀ history, fullBits (frames history) = full)
    (realized : RecordedRealization frames pointOf fault
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage [] trace)
    (pointsEq : points = pathPoints pointOf [] trace)
    (empty : scan (fun point => classify fault point known)
      (fun point => oracle fault point point full) points = none) :
    ValidPath (choices frames) (keep frames)
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage [] trace := by
  have bounded := recorded_realization_bounded frames pointOf fault
    Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage [] trace realized
  have good := recorded_realization_good frames pointOf fault known full
    knownEq fullEq Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
    [] trace realized
  apply empty_recorded_scan_is_valid_path
    (choices frames) (keep frames) pointOf
    (fun point => classify fault point known)
    (fun point => oracle fault point point full)
    Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
    [] trace bounded good
  simpa only [pointsEq] using empty

end Cryptopals.Fault66DirectConsumedPath
