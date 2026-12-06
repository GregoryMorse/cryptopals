import Reliability
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 100000
set_option exponentiation.threshold 500000

/-! A more conservative *conditional* numerical allocation for 123 full-width
stages if a source law can justify at least one success in 4096 uniform
choices at every reached history. This does not derive that law for the
deterministic SHA-based source, or assert 4096 as its true denominator. -/
namespace Cryptopals.Fault66RebudgetedFullWidth

def attemptsPerStage : Nat := 1024 * 420

theorem conditional_4096_budget :
    Cryptopals.Reliability.MeetsUnionBound
      123 4095 4096 attemptsPerStage 128 := by
  unfold Cryptopals.Reliability.MeetsUnionBound attemptsPerStage
  have chunk : 5 * 4095 ^ 1024 ≤ 4 * 4096 ^ 1024 := by
    decide +kernel
  have repeated := Nat.pow_le_pow_left chunk 420
  have factors :
      5 ^ 420 * 4095 ^ (1024 * 420) ≤
        4 ^ 420 * 4096 ^ (1024 * 420) := by
    calc
      5 ^ 420 * 4095 ^ (1024 * 420) =
          (5 * 4095 ^ 1024) ^ 420 := by
            rw [Nat.mul_pow, Nat.pow_mul]
      _ ≤ (4 * 4096 ^ 1024) ^ 420 := repeated
      _ = 4 ^ 420 * 4096 ^ (1024 * 420) := by
            rw [Nat.mul_pow, Nat.pow_mul]
  have allocation : 123 * 2 ^ 128 * 4 ^ 420 ≤ 5 ^ 420 := by
    decide +kernel
  have scaled :
      (123 * 4095 ^ (1024 * 420) * 2 ^ 128) * 4 ^ 420 ≤
        4096 ^ (1024 * 420) * 4 ^ 420 := by
    calc
      (123 * 4095 ^ (1024 * 420) * 2 ^ 128) * 4 ^ 420 =
          (123 * 2 ^ 128 * 4 ^ 420) * 4095 ^ (1024 * 420) := by
            ring
      _ ≤ 5 ^ 420 * 4095 ^ (1024 * 420) :=
            Nat.mul_le_mul_right _ allocation
      _ ≤ 4 ^ 420 * 4096 ^ (1024 * 420) := factors
      _ = 4096 ^ (1024 * 420) * 4 ^ 420 := by
            ring
  exact le_of_mul_le_mul_right scaled (by positivity)

theorem coordinate_allocation :
    123 * attemptsPerStage ≤ 2 ^ 26 - 1 := by
  decide

def adaptiveFailureCount (choices : Nat)
    (continues : List (Fin choices) → Fin choices → Bool) :
    Nat → List (Fin choices) → Nat
  | 0, _ => 1
  | attempts + 1, history =>
      ∑ choice : Fin choices,
        if continues history choice then
          adaptiveFailureCount choices continues attempts
            (history ++ [choice]) else 0

theorem adaptive_failure_count_le (choices failure : Nat)
    (continues : List (Fin choices) → Fin choices → Bool)
    (hazard : ∀ history,
      ((Finset.univ : Finset (Fin choices)).filter
        (fun choice => continues history choice = true)).card ≤ failure) :
    ∀ attempts history,
      adaptiveFailureCount choices continues attempts history ≤
        failure ^ attempts := by
  intro attempts
  induction attempts with
  | zero =>
      intro history
      simp [adaptiveFailureCount]
  | succ previous ih =>
      intro history
      change (∑ choice : Fin choices,
        if continues history choice then
          adaptiveFailureCount choices continues previous
            (history ++ [choice]) else 0) ≤
              failure ^ (previous + 1)
      calc
        _ ≤ ∑ choice : Fin choices,
            if continues history choice then failure ^ previous else 0 := by
              apply Finset.sum_le_sum
              intro choice _
              split
              · exact ih (history ++ [choice])
              · exact le_refl 0
        _ = ((Finset.univ : Finset (Fin choices)).filter
              (fun choice => continues history choice = true)).card *
                failure ^ previous := by
              simp [Finset.sum_ite]
        _ ≤ failure * failure ^ previous :=
          Nat.mul_le_mul_right _ (hazard history)
        _ = failure ^ (previous + 1) := by rw [pow_succ, mul_comm]

theorem full_length_adaptive_tree_budget
    (continues : List (Fin 4096) → Fin 4096 → Bool)
    (hazard : ∀ history,
      ((Finset.univ : Finset (Fin 4096)).filter
        (fun choice => continues history choice = true)).card ≤ 4095) :
    123 * adaptiveFailureCount 4096 continues attemptsPerStage [] *
      2 ^ 128 ≤ 4096 ^ attemptsPerStage := by
  have count := adaptive_failure_count_le 4096 4095
    continues hazard attemptsPerStage []
  have weighted := Nat.mul_le_mul_left 123 count
  have scaled := Nat.mul_le_mul_right (2 ^ 128) weighted
  exact scaled.trans conditional_4096_budget

end Cryptopals.Fault66RebudgetedFullWidth
