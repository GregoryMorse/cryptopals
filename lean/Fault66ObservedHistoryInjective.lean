import Fault66FinitePriorTranscript

set_option autoImplicit false
set_option Elab.async false

/-! The bounded transcript is an exact encoding of the completed history:
equal encodings cannot conceal a different length or a different choice. -/
namespace Cryptopals.Fault66ObservedHistoryInjective

open Cryptopals.Fault66FinitePriorTranscript

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem encode_history_injective_on_bounded
    (first second : List Nat)
    (firstLength : first.length ≤ attempts)
    (secondLength : second.length ≤ attempts)
    (firstBound : ∀ value ∈ first, value <
      Cryptopals.Fault66ChoiceUpperBound.choiceUpper)
    (secondBound : ∀ value ∈ second, value <
      Cryptopals.Fault66ChoiceUpperBound.choiceUpper)
    (same : encodeHistory first firstBound =
      encodeHistory second secondBound) :
    first = second := by
  have firstNotShort : ¬ first.length < second.length := by
    intro short
    let slot : Fin attempts := ⟨first.length,
      lt_of_lt_of_le short secondLength⟩
    have after := encode_history_after first firstBound slot
      (Nat.le_refl first.length)
    have before := encode_history_at second secondBound slot short
    have sameAt := congrArg
      (fun encoded : BoundedStageTrace => (encoded slot).map Fin.val)
      same
    rw [after, before] at sameAt
    simp at sameAt
  have secondNotShort : ¬ second.length < first.length := by
    intro short
    let slot : Fin attempts := ⟨second.length,
      lt_of_lt_of_le short firstLength⟩
    have before := encode_history_at first firstBound slot short
    have after := encode_history_after second secondBound slot
      (Nat.le_refl second.length)
    have sameAt := congrArg
      (fun encoded : BoundedStageTrace => (encoded slot).map Fin.val)
      same
    rw [before, after] at sameAt
    simp at sameAt
  have lengthEq : first.length = second.length := by omega
  apply List.ext_get lengthEq
  intro index firstInside secondInside
  let slot : Fin attempts := ⟨index,
    lt_of_lt_of_le firstInside firstLength⟩
  have firstAt := encode_history_at first firstBound slot firstInside
  have secondAt := encode_history_at second secondBound slot secondInside
  have sameAt := congrArg
    (fun encoded : BoundedStageTrace => (encoded slot).map Fin.val)
    same
  rw [firstAt, secondAt] at sameAt
  exact Option.some.inj sameAt

end Cryptopals.Fault66ObservedHistoryInjective
