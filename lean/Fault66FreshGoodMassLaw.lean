import Fault66DirectWeightedStageEvent

set_option autoImplicit false
set_option Elab.async false

/-! Derive the weighted continuation law from a child-event mass partition
and uniform mass only for successful, fresh indexed choices. No uniformity
is required of choices that reuse prior point-pair inputs. -/
namespace Cryptopals.Fault66FreshGoodMassLaw

open MeasureTheory
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectWeightedStageEvent
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66VariableChoiceComposition

theorem weighted_of_good_total_mass
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) (frames : List Nat → SourceFrame)
    (reached : List Nat → Set Ω)
    (partition : ∀ history, history.length <
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage →
      (∑ choice : Fin (choices frames history),
        P.real (reached (history ++ [choice.val]))) ≤
          P.real (reached history))
    (goodTotal : ∀ history, history.length <
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage →
      P.real (reached history) / 4097 ≤
        ∑ choice : Fin (choices frames history),
          if keep frames history choice.val then 0 else
            P.real (reached (history ++ [choice.val]))) :
    WeightedLaw P frames reached := by
  intro history withinCap
  let parent := P.real (reached history)
  let child : Fin (choices frames history) → ℝ :=
    fun choice => P.real (reached (history ++ [choice.val]))
  let badMass := ∑ choice : Fin (choices frames history),
    if keep frames history choice.val then child choice else 0
  let goodMass := ∑ choice : Fin (choices frames history),
    if keep frames history choice.val then 0 else child choice
  have split : badMass + goodMass =
      ∑ choice : Fin (choices frames history), child choice := by
    rw [← Finset.sum_add_distrib]
    apply Finset.sum_congr rfl
    intro choice _
    cases keep frames history choice.val <;> simp
  have whole : (∑ choice : Fin (choices frames history),
      child choice) ≤ parent := partition history withinCap
  have floor : parent / 4097 ≤ goodMass :=
    goodTotal history withinCap
  have identity : parent - parent / 4097 =
      ((4096 : ℝ) / 4097) * parent := by ring
  change badMass ≤ ((4096 : ℝ) / 4097) * parent
  linarith

theorem weighted_of_fresh_good_mass
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) (frames : List Nat → SourceFrame)
    (reached : List Nat → Set Ω)
    (partition : ∀ history, history.length <
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage →
      (∑ choice : Fin (choices frames history),
        P.real (reached (history ++ [choice.val]))) ≤
          P.real (reached history))
    (freshGood : ∀ history,
      history.length <
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage →
      ∀ choice : Fin (choices frames history),
      keep frames history choice.val = false →
        P.real (reached (history ++ [choice.val])) ≥
          P.real (reached history) /
            (choices frames history : ℝ)) :
    WeightedLaw P frames reached := by
  intro history withinCap
  let n := choices frames history
  let parent := P.real (reached history)
  let child : Fin n → ℝ := fun choice =>
    P.real (reached (history ++ [choice.val]))
  let bad : Finset (Fin n) := Finset.univ.filter
    (fun choice => keep frames history choice.val = true)
  let good : Finset (Fin n) := Finset.univ.filter
    (fun choice => keep frames history choice.val = false)
  have nPositive : 0 < n := source_choices_positive (frames history)
  have nRealPositive : (0 : ℝ) < n := by exact_mod_cast nPositive
  have parentNonneg : 0 ≤ parent := measureReal_nonneg
  have counts : bad.card + good.card = n := by
    have h := Finset.card_filter_add_card_filter_not
      (s := (Finset.univ : Finset (Fin n)))
        (fun choice => keep frames history choice.val = true)
    have goodEq : good = (Finset.univ : Finset (Fin n)).filter
        (fun choice => ¬ keep frames history choice.val = true) := by
      ext choice
      cases hChoice : keep frames history choice.val <;>
        simp [good, hChoice]
    rw [goodEq]
    simpa [bad] using h
  have hazardNat : 4097 * bad.card ≤ 4096 * n := by
    simpa only [bad, n, badChoices] using adaptive_hazard frames history
  have goodNat : n ≤ 4097 * good.card := by omega
  have goodReal : (n : ℝ) ≤ 4097 * (good.card : ℝ) := by
    exact_mod_cast goodNat
  have goodRatio : (1 : ℝ) / 4097 ≤ (good.card : ℝ) / n := by
    apply (div_le_div_iff₀ (by norm_num : (0 : ℝ) < 4097)
      nRealPositive).2
    simpa only [one_mul, mul_comm] using goodReal
  have goodFloor : parent / 4097 ≤
      (good.card : ℝ) * (parent / n) := by
    have scaled := mul_le_mul_of_nonneg_right goodRatio parentNonneg
    calc
      parent / 4097 = ((1 : ℝ) / 4097) * parent := by ring
      _ ≤ ((good.card : ℝ) / n) * parent := scaled
      _ = (good.card : ℝ) * (parent / n) := by ring
  have goodMass : (good.card : ℝ) * (parent / n) ≤
      ∑ choice ∈ good, child choice := by
    calc
      (good.card : ℝ) * (parent / n) =
          ∑ _choice ∈ good, parent / n := by
        simp only [Finset.sum_const, nsmul_eq_mul]
      _ ≤ ∑ choice ∈ good, child choice := by
        apply Finset.sum_le_sum
        intro choice member
        exact freshGood history withinCap choice
          (Finset.mem_filter.mp member).2
  have splitMass :
      (∑ choice : Fin n,
        if keep frames history choice.val then child choice else 0) +
      (∑ choice ∈ good, child choice) =
        ∑ choice : Fin n, child choice := by
    have goodSum : (∑ choice ∈ good, child choice) =
        ∑ choice : Fin n,
          if keep frames history choice.val then 0 else child choice := by
      change (∑ choice ∈ (Finset.univ : Finset (Fin n)).filter
        (fun choice => keep frames history choice.val = false),
          child choice) = _
      rw [Finset.sum_filter]
      apply Finset.sum_congr rfl
      intro choice _
      cases keep frames history choice.val <;> simp
    rw [goodSum]
    rw [← Finset.sum_add_distrib]
    apply Finset.sum_congr rfl
    intro choice _
    cases keep frames history choice.val <;> simp
  have whole : (∑ choice : Fin n, child choice) ≤ parent :=
    partition history withinCap
  have bound :
      (∑ choice : Fin n,
        if keep frames history choice.val then child choice else 0) ≤
          ((4096 : ℝ) / 4097) * parent := by
    have combined := le_trans goodFloor goodMass
    have remaining :
        (∑ choice : Fin n,
          if keep frames history choice.val then child choice else 0) +
            parent / 4097 ≤ parent := by
      rw [← splitMass] at whole
      linarith
    have rateIdentity : parent - parent / 4097 =
        ((4096 : ℝ) / 4097) * parent := by ring
    linarith
  exact bound

theorem all_stages_weighted
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω)
    (frames : Fin 123 → List Nat → SourceFrame)
    (reached : Fin 123 → List Nat → Set Ω)
    (partition : ∀ stage history, history.length <
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage →
      (∑ choice : Fin (choices (frames stage) history),
        P.real (reached stage (history ++ [choice.val]))) ≤
          P.real (reached stage history))
    (freshGood : ∀ stage history,
      history.length <
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage →
      ∀ choice : Fin (choices (frames stage) history),
      keep (frames stage) history choice.val = false →
        P.real (reached stage (history ++ [choice.val])) ≥
          P.real (reached stage history) /
            (choices (frames stage) history : ℝ)) :
    ∀ stage, WeightedLaw P (frames stage) (reached stage) := by
  intro stage
  exact weighted_of_fresh_good_mass P (frames stage) (reached stage)
    (partition stage) (freshGood stage)

end Cryptopals.Fault66FreshGoodMassLaw
