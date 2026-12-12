import Fault66FiniteHostCoverage
import Fault66DirectChoiceTree

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A complete valid path transfers to another frame family if the two
families agree on every visited proper prefix. -/
namespace Cryptopals.Fault66ValidPathFrameTransfer

open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66SourceTrialBridge

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem valid_path_transfer
    (first second : List Nat → SourceFrame)
    (trace : List Nat)
    (agree : ∀ segment, segment.length < attempts →
      (∃ tail, trace = segment ++ tail) →
      second segment = first segment)
    (remaining : Nat) (history path : List Nat)
    (budget : history.length + remaining = attempts)
    (whole : trace = history ++ path)
    (valid : ValidPath (choices first) (keep first)
      remaining history path) :
    ValidPath (choices second) (keep second)
      remaining history path := by
  induction remaining generalizing history path with
  | zero =>
      change path = [] at valid ⊢
      exact valid
  | succ previous ih =>
      obtain ⟨index, rest, pathEq, inRange, continuing, validTail⟩ := valid
      subst path
      have frameEq : second history = first history :=
        agree history (by omega) ⟨index :: rest, whole⟩
      refine ⟨index, rest, rfl, ?_, ?_, ?_⟩
      · change index < sourceChoices (second history)
        rw [frameEq]
        exact inRange
      · change (if h : index < sourceChoices (second history) then
            sourceKeep (second history) ⟨index, h⟩ else false) = true
        rw [frameEq]
        exact continuing
      · have tailBudget :
            (history ++ [index]).length + previous = attempts := by
          simp only [List.length_append, List.length_singleton]
          omega
        have tailWhole : trace = (history ++ [index]) ++ rest := by
          simpa only [List.append_assoc, List.singleton_append] using whole
        exact ih (history ++ [index]) rest tailBudget tailWhole validTail

end Cryptopals.Fault66ValidPathFrameTransfer
