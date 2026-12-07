import Fault66VariableChoiceComposition
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Interpret the finite adaptive failure tree as an event under a local
reached-history law. The premise bounds each child-history mass by one
uniform share of its parent. It is intentionally a source-law premise, not
an assertion about deterministic SHA-256. -/
namespace Cryptopals.Fault66ReachedHistoryLaw

open MeasureTheory
open Cryptopals.Fault66VariableChoiceComposition

def continuedFailure {Ω : Type*}
    (choices : List Nat → Nat) (continues : List Nat → Nat → Bool)
    (reached : List Nat → Set Ω) : Nat → List Nat → Set Ω
  | 0, history => reached history
  | attempts + 1, history =>
      ⋃ choice : Fin (choices history),
        if continues history choice.val then
          continuedFailure choices continues reached attempts
            (history ++ [choice.val])
        else ∅

theorem failure_mass_nonneg
    (choices : List Nat → Nat) (continues : List Nat → Nat → Bool)
    (attempts : Nat) (history : List Nat) :
    0 ≤ failureMass choices continues attempts history := by
  induction attempts generalizing history with
  | zero => simp [failureMass]
  | succ previous ih =>
      rw [failureMass]
      apply div_nonneg
      · apply Finset.sum_nonneg
        intro choice _
        split_ifs
        · exact ih (history ++ [choice.val])
        · exact le_refl _
      · positivity

theorem continued_failure_le_mass
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω)
    (choices : List Nat → Nat) (continues : List Nat → Nat → Bool)
    (reached : List Nat → Set Ω)
    (law : ∀ history (choice : Fin (choices history)),
      P.real (reached (history ++ [choice.val])) ≤
        P.real (reached history) / (choices history : ℝ))
    (attempts : Nat) (history : List Nat) :
    P.real (continuedFailure choices continues reached attempts history) ≤
      P.real (reached history) *
        (↑(failureMass choices continues attempts history) : ℝ) := by
  induction attempts generalizing history with
  | zero => simp [continuedFailure, failureMass]
  | succ previous ih =>
      let branch : Fin (choices history) → Set Ω := fun choice =>
        if continues history choice.val then
          continuedFailure choices continues reached previous
            (history ++ [choice.val])
        else ∅
      have branchBound (choice : Fin (choices history)) :
          P.real (branch choice) ≤
            if continues history choice.val then
              P.real (reached history) / (choices history : ℝ) *
                (↑(failureMass choices continues previous
                  (history ++ [choice.val])) : ℝ)
            else 0 := by
        by_cases active : continues history choice.val = true
        · simp only [branch, active, ite_true]
          have tail := ih (history ++ [choice.val])
          have nonnegative :
              (0 : ℝ) ≤
                (↑(failureMass choices continues previous
                  (history ++ [choice.val])) : ℝ) :=
            Rat.cast_nonneg.mpr (failure_mass_nonneg choices continues
              previous (history ++ [choice.val]))
          exact tail.trans (mul_le_mul_of_nonneg_right
            (law history choice) nonnegative)
        · simp [branch, active]
      calc
        P.real (continuedFailure choices continues reached
          (previous + 1) history) = P.real (⋃ choice, branch choice) := rfl
        _ ≤ ∑ choice, P.real (branch choice) :=
          measureReal_iUnion_fintype_le _
        _ ≤ ∑ choice : Fin (choices history),
            if continues history choice.val then
              P.real (reached history) / (choices history : ℝ) *
                (↑(failureMass choices continues previous
                  (history ++ [choice.val])) : ℝ)
            else 0 := by
          apply Finset.sum_le_sum
          intro choice _
          exact branchBound choice
        _ = P.real (reached history) *
            (↑(failureMass choices continues (previous + 1) history) : ℝ) := by
          simp only [failureMass, Rat.cast_div, Rat.cast_sum,
            Rat.cast_natCast]
          calc
            (∑ choice : Fin (choices history),
              if continues history choice.val then
                P.real (reached history) / (choices history : ℝ) *
                  (↑(failureMass choices continues previous
                    (history ++ [choice.val])) : ℝ)
              else 0) =
                ∑ choice : Fin (choices history),
                  P.real (reached history) / (choices history : ℝ) *
                    (↑(if continues history choice.val then
                      failureMass choices continues previous
                        (history ++ [choice.val]) else 0) : ℝ) := by
              apply Finset.sum_congr rfl
              intro choice _
              split_ifs <;> simp
            _ = _ := by
              rw [← Finset.mul_sum]
              ring

end Cryptopals.Fault66ReachedHistoryLaw
