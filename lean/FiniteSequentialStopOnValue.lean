import FiniteSequentialAdaptiveLaw

set_option autoImplicit false
set_option Elab.async false

/-! A causal reader that stops after the first failed value is a deterministic
    prefix of the reader that stops only when its controller terminates. The
    failed value is included in the observed transcript. -/
namespace Cryptopals.FiniteSequentialStopOnValue

open Cryptopals.FiniteSequentialAdaptiveLaw
open Cryptopals.FiniteAdaptiveTranscriptEvent

def throughFirst {α : Type*} (bad : α → Bool) : List α → List α
  | [] => []
  | value :: rest =>
      if bad value then [value] else value :: throughFirst bad rest

def stopNext {Index α : Type*} (next : List α → Option Index)
    (bad : α → Bool) (history : List α) : Option Index :=
  if history.any bad then none else next history

theorem observed_stop_eq_through_first {Index α : Type*}
    (next : List α → Option Index) (bad : α → Bool)
    (history source : List α) (fuel : Nat)
    (clean : history.any bad = false) :
    observedFromSequence (stopNext next bad) history fuel source =
      throughFirst bad (observedFromSequence next history fuel source) := by
  induction fuel generalizing history source with
  | zero => simp [observedFromSequence, throughFirst]
  | succ previous ih =>
      cases source with
      | nil => rfl
      | cons value rest =>
          cases chosen : next history with
          | none => simp [observedFromSequence, stopNext, clean, chosen,
              throughFirst]
          | some slot =>
              by_cases failed : bad value = true
              · have nowFailed : (history ++ [value]).any bad = true := by
                  simp [List.any_append, failed]
                simp [observedFromSequence, stopNext, clean, chosen,
                  throughFirst, failed]
                cases previous <;> cases rest <;>
                  simp [observedFromSequence, stopNext, nowFailed]
              · have stillClean : (history ++ [value]).any bad = false := by
                  simp [List.any_append, clean, Bool.eq_false_iff.mpr failed]
                have tail := ih (history ++ [value]) rest stillClean
                simp [observedFromSequence, stopNext, clean, chosen,
                  throughFirst, failed, tail]

theorem initial_observed_stop_eq_prefix {Index α : Type*}
    (next : List α → Option Index) (bad : α → Bool)
    (source : List α) (fuel : Nat) :
    observedFromSequence (stopNext next bad) [] fuel source =
      throughFirst bad (observedFromSequence next [] fuel source) := by
  exact observed_stop_eq_through_first next bad [] source fuel rfl

theorem oracle_stop_eq_through_first {Index α : Type*}
    (next : List α → Option Index) (bad : α → Bool)
    (oracle : Index → α) (history : List α) (fuel : Nat)
    (clean : history.any bad = false) :
    observedFromOracle (stopNext next bad) oracle history fuel =
      throughFirst bad (observedFromOracle next oracle history fuel) := by
  induction fuel generalizing history with
  | zero => simp [observedFromOracle, throughFirst]
  | succ previous ih =>
      cases chosen : next history with
      | none => simp [observedFromOracle, stopNext, clean, chosen,
          throughFirst]
      | some slot =>
          by_cases failed : bad (oracle slot) = true
          · have nowFailed : (history ++ [oracle slot]).any bad = true := by
              simp [List.any_append, failed]
            simp [observedFromOracle, stopNext, clean, chosen,
              throughFirst, failed]
            cases previous <;>
              simp [observedFromOracle, stopNext, nowFailed]
          · have stillClean : (history ++ [oracle slot]).any bad = false := by
              simp [List.any_append, clean, Bool.eq_false_iff.mpr failed]
            have tail := ih (history ++ [oracle slot]) stillClean
            simp [observedFromOracle, stopNext, clean, chosen,
              throughFirst, failed, tail]

theorem initial_oracle_stop_eq_prefix {Index α : Type*}
    (next : List α → Option Index) (bad : α → Bool)
    (oracle : Index → α) (fuel : Nat) :
    observedFromOracle (stopNext next bad) oracle [] fuel =
      throughFirst bad (observedFromOracle next oracle [] fuel) := by
  exact oracle_stop_eq_through_first next bad oracle [] fuel rfl

end Cryptopals.FiniteSequentialStopOnValue
