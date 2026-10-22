import Rsa39CoreSubsetLaw

/-!
First eligible-prime hits in the actual selected source candidate calls.
Optional early stops can reduce returned mass, but cannot favor any prime
subset at the initial hit. Conditional subset domination is the tool needed
for the second search and for clean rejected-pair prefixes.
-/

namespace Cryptopals.Rsa39FirstHitLaw

open Cryptopals.Rsa39CoreSubsetLaw
open Cryptopals.Rsa39CandidatePrefixEvent
open Cryptopals.Rsa39CandidatePrefixCausal
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39SlotSelector
open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

def PrefixCondition {Ω : Type*} [MeasurableSpace Ω]
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex) (side : SideIndex) (current : Set Ω) : Prop :=
  ∀ (trial : CandidateIndex) (choice : SlotChoice),
    ∃ pastEvent : Set (Finset.range choice.2.1.val → Fin 256),
      MeasurableSet pastEvent ∧
      ({ω | selectedDraw bytes round side trial ω = some choice} ∩
        ({ω | MissedPrefix bytes round side trial.val ω} ∩ current)) =
          pastBytes bytes choice.2.1.val ⁻¹' pastEvent

def FirstHitAtOn {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core)
    (trial : CandidateIndex) (current : Set Ω) : Set Ω :=
  ⋃ choice : SlotChoice,
    ({ω | selectedDraw bytes round side trial ω = some choice} ∩
      ({ω | MissedPrefix bytes round side trial.val ω} ∩ current)) ∩
      {ω | CoreOutput cores (fun byte => bytes byte ω) choice.2.1.val}

def FirstHitOn {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core) (current : Set Ω) : Set Ω :=
  ⋃ trial : CandidateIndex, FirstHitAtOn bytes round side cores trial current

theorem unconditional_prefix_condition {Ω : Type*} [MeasurableSpace Ω]
    (bytes : Nat → Ω → Fin 256) (round : RoundIndex) (side : SideIndex) :
    PrefixCondition bytes round side Set.univ := by
  intro trial choice
  simpa only [Set.inter_univ] using selected_missedPrefix_fiber_is_prefix bytes round side trial choice

theorem firstHitAt_prefix {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core)
    (trial : CandidateIndex) (current : Set Ω) (ω : Ω)
    (hHit : ω ∈ FirstHitAtOn bytes round side cores trial current) :
    MissedPrefix bytes round side trial.val ω ∧ ω ∈ current := by
  obtain ⟨_, hFiber, _⟩ := Set.mem_iUnion.mp hHit
  exact hFiber.2

theorem firstHitAt_not_missedDraw {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core)
    (hSubset : cores ⊆ primeCores) (trial : CandidateIndex) (current : Set Ω) (ω : Ω)
    (hHit : ω ∈ FirstHitAtOn bytes round side cores trial current) :
    ¬MissedDraw bytes round side trial ω := by
  obtain ⟨choice, hFiber, word, hSome, hCore⟩ := Set.mem_iUnion.mp hHit
  rintro ⟨badChoice, hSelectedBad, badWord, hSomeBad, hNotPrime⟩
  have hChoice : choice = badChoice := Option.some.inj (hFiber.1.symm.trans hSelectedBad)
  cases hChoice
  have hWord : word = badWord := Option.some.inj (hSome.symm.trans hSomeBad)
  rw [← hWord] at hNotPrime
  exact hNotPrime (hSubset hCore)

theorem firstHitAt_pairwise_disjoint {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core)
    (hSubset : cores ⊆ primeCores) (current : Set Ω) :
    Pairwise (fun i j : CandidateIndex => Disjoint
      (FirstHitAtOn bytes round side cores i current) (FirstHitAtOn bytes round side cores j current)) := by
  intro first second hDifferent
  apply Set.disjoint_left.mpr
  intro ω hFirst hSecond
  have hNe : first.val ≠ second.val := by
    intro hEq; exact hDifferent (Fin.ext hEq)
  rcases lt_or_gt_of_ne hNe with hLess | hGreater
  · exact firstHitAt_not_missedDraw bytes round side cores hSubset first current ω hFirst
      ((firstHitAt_prefix bytes round side cores second current ω hSecond).1 first hLess)
  · exact firstHitAt_not_missedDraw bytes round side cores hSubset second current ω hSecond
      ((firstHitAt_prefix bytes round side cores first current ω hFirst).1 second hGreater)

theorem firstHitAt_measurable
    {Ω : Type*} [MeasurableSpace Ω]
    (bytes : Nat → Ω → Fin 256) (hMeasurable : ∀ index, Measurable (bytes index))
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core)
    (trial : CandidateIndex) (current : Set Ω) (hPrefix : PrefixCondition bytes round side current) :
    MeasurableSet (FirstHitAtOn bytes round side cores trial current) := by
  classical
  exact stopped_coreOutput_measurable bytes hMeasurable cores (selectedDraw bytes round side trial)
    (fun choice : SlotChoice => choice.2.1.val)
    ({ω | MissedPrefix bytes round side trial.val ω} ∩ current) (hPrefix trial)

theorem firstHitOn_measurable
    {Ω : Type*} [MeasurableSpace Ω]
    (bytes : Nat → Ω → Fin 256) (hMeasurable : ∀ index, Measurable (bytes index))
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core) (current : Set Ω)
    (hPrefix : PrefixCondition bytes round side current) :
    MeasurableSet (FirstHitOn bytes round side cores current) := by
  exact MeasurableSet.iUnion (fun trial =>
    firstHitAt_measurable bytes hMeasurable round side cores trial current hPrefix)

theorem firstHitAt_ratio_on
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core) (trial : CandidateIndex)
    (current : Set Ω) (hPrefix : PrefixCondition bytes round side current) :
    (primeCores.card : ℝ) * P.real (FirstHitAtOn bytes round side cores trial current) =
      (cores.card : ℝ) * P.real (FirstHitAtOn bytes round side primeCores trial current) := by
  classical
  exact stopped_coreOutput_ratio_on P bytes hIndependent hMeasurable hUniform cores primeCores
    (selectedDraw bytes round side trial) (fun choice : SlotChoice => choice.2.1.val)
    ({ω | MissedPrefix bytes round side trial.val ω} ∩ current) (hPrefix trial)

theorem firstHitOn_ratio_on
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core) (hSubset : cores ⊆ primeCores)
    (current : Set Ω) (hPrefix : PrefixCondition bytes round side current) :
    (primeCores.card : ℝ) * P.real (FirstHitOn bytes round side cores current) =
      (cores.card : ℝ) * P.real (FirstHitOn bytes round side primeCores current) := by
  classical
  unfold FirstHitOn
  rw [measureReal_iUnion_fintype (h' := fun _ => measure_ne_top P _)
      (firstHitAt_pairwise_disjoint bytes round side cores hSubset current)
      (fun trial => firstHitAt_measurable bytes hMeasurable round side cores trial current hPrefix),
    measureReal_iUnion_fintype (h' := fun _ => measure_ne_top P _)
      (firstHitAt_pairwise_disjoint bytes round side primeCores (Finset.Subset.refl _) current)
      (fun trial => firstHitAt_measurable bytes hMeasurable round side primeCores trial current hPrefix),
    Finset.mul_sum, Finset.mul_sum]
  exact Finset.sum_congr rfl (fun trial _ =>
    firstHitAt_ratio_on P bytes hIndependent hMeasurable hUniform round side cores trial current hPrefix)

theorem firstHitOn_subset_current {Ω : Type*} (bytes : Nat → Ω → Fin 256)
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core) (current : Set Ω) :
    FirstHitOn bytes round side cores current ⊆ current := by
  intro ω hHit
  obtain ⟨trial, hTrial⟩ := Set.mem_iUnion.mp hHit
  exact (firstHitAt_prefix bytes round side cores trial current ω hTrial).2

theorem firstHitOn_subset_domination
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core) (hSubset : cores ⊆ primeCores)
    (current : Set Ω) (hPrefix : PrefixCondition bytes round side current) :
    (primeCores.card : ℝ) * P.real (FirstHitOn bytes round side cores current) ≤
      (cores.card : ℝ) * P.real current := by
  rw [firstHitOn_ratio_on P bytes hIndependent hMeasurable hUniform round side cores hSubset current hPrefix]
  exact mul_le_mul_of_nonneg_left
    (measureReal_mono (firstHitOn_subset_current bytes round side primeCores current)) (by positivity)

theorem source_firstHit_ratio
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core) (hSubset : cores ⊆ primeCores) :
    (primeCores.card : ℝ) * P.real (FirstHitOn bytes round side cores Set.univ) =
      (cores.card : ℝ) * P.real (FirstHitOn bytes round side primeCores Set.univ) :=
  firstHitOn_ratio_on P bytes hIndependent hMeasurable hUniform round side cores hSubset Set.univ
    (unconditional_prefix_condition bytes round side)

theorem source_firstHit_subset_bound
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (round : RoundIndex) (side : SideIndex) (cores : Finset Core) (hSubset : cores ⊆ primeCores) :
    (primeCores.card : ℝ) * P.real (FirstHitOn bytes round side cores Set.univ) ≤ (cores.card : ℝ) := by
  have hBound := firstHitOn_subset_domination P bytes hIndependent hMeasurable hUniform
    round side cores hSubset Set.univ (unconditional_prefix_condition bytes round side)
  have hUnit : P.real Set.univ = 1 := by simp [measureReal_def]
  rw [hUnit, mul_one] at hBound
  exact hBound

end Cryptopals.Rsa39FirstHitLaw
