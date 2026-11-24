import PaddingAdaptiveResumeJoin47
import PaddingMultiLinearWork47

set_option autoImplicit false

namespace Cryptopals.PaddingSampledWork47
open PaddingIntervals PaddingOracleHostRefine PaddingOracleHostMerge
open PaddingRefinementWork47 PaddingMultiLinearWork47
open PaddingSourceController PaddingMergedComponentBound47
open PaddingSampledIntervals47 PaddingSampledResume47 PaddingAdaptiveResumeJoin47
open PaddingWholeWork47 PaddingWholeMultiplierCap47
open PaddingUniformBudget
open UniformBelowCounting UniformBelowLayout UniformBelowSource

def proposalCost (oracle : Int → Bool) (modulus b : Int)
    (intervals : List Interval) : Option Nat → Nat
  | none => 0
  | some value =>
      if oracle ((value : Int) + 1) then
        proposalCount intervals ((value : Int) + 1) modulus b
      else 0

def sortCost (oracle : Int → Bool) (modulus b : Int)
    (intervals : List Interval) : Option Nat → Nat
  | none => 0
  | some value =>
      if oracle ((value : Int) + 1) then
        (sortMeasured (rawRefine intervals ((value : Int) + 1) modulus b)).2
      else 0

def proposalWork (oracle : Int → Bool) (modulus b : Int) :
    List (Option Nat) → List Interval → Nat
  | [], _ => 0
  | query :: rest, intervals =>
      proposalCost oracle modulus b intervals query +
        proposalWork oracle modulus b rest (sampledStep oracle modulus b intervals query)

def sortWork (oracle : Int → Bool) (modulus b : Int) :
    List (Option Nat) → List Interval → Nat
  | [], _ => 0
  | query :: rest, intervals =>
      sortCost oracle modulus b intervals query +
        sortWork oracle modulus b rest (sampledStep oracle modulus b intervals query)

theorem sampled_step_domain_and_length (oracle : Int → Bool) (modulus b : Int)
    (intervals : List Interval) (query : Option Nat)
    (domain : IntervalDomain b intervals)
    (lengthBound : intervals.length ≤ b.toNat) :
    IntervalDomain b (sampledStep oracle modulus b intervals query) ∧
      (sampledStep oracle modulus b intervals query).length ≤ b.toNat := by
  cases query with
  | none => simpa [sampledStep] using And.intro domain lengthBound
  | some value =>
      by_cases accepted : oracle ((value : Int) + 1) = true
      · simpa [sampledStep, accepted] using
          And.intro (refine_domain b modulus ((value : Int) + 1) intervals domain)
            (refine_components_le_width b modulus ((value : Int) + 1) intervals domain)
      · simpa [sampledStep, accepted] using And.intro domain lengthBound

/-- At most one quotient scan and one insertion sort occur per accepted
    observation. The explicit bound covers any valid state with at most b
    interval components and any source multiplier at most capValue. -/
theorem replay_work_le (oracle : Int → Bool) (modulus b capValue : Int)
    (observations : List (Option Nat)) (intervals : List Interval)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : IntervalDomain b intervals)
    (lengthBound : intervals.length ≤ b.toNat)
    (queryBound : ∀ value, some value ∈ observations → (value : Int) + 1 ≤ capValue) :
    let unit := b.toNat * (capValue.toNat + 1)
    proposalWork oracle modulus b observations intervals ≤ observations.length * unit ∧
      sortWork oracle modulus b observations intervals ≤
        observations.length * (unit * unit) := by
  induction observations generalizing intervals with
  | nil => simp [proposalWork, sortWork]
  | cons query rest ih =>
      let unit := b.toNat * (capValue.toNat + 1)
      have next := sampled_step_domain_and_length oracle modulus b intervals query
        domain lengthBound
      have tailBound : ∀ value, some value ∈ rest → (value : Int) + 1 ≤ capValue := by
        intro value member
        exact queryBound value (List.mem_cons_of_mem _ member)
      have tail := ih (sampledStep oracle modulus b intervals query)
        next.1 next.2 tailBound
      change proposalCost oracle modulus b intervals query +
          proposalWork oracle modulus b rest (sampledStep oracle modulus b intervals query) ≤
            (query :: rest).length * unit ∧
        sortCost oracle modulus b intervals query +
          sortWork oracle modulus b rest (sampledStep oracle modulus b intervals query) ≤
            (query :: rest).length * (unit * unit)
      cases query with
      | none =>
          simp only [proposalCost, sortCost, Nat.zero_add, List.length_cons]
          constructor
          · calc
              _ ≤ rest.length * unit := tail.1
              _ ≤ (rest.length + 1) * unit := by simp [Nat.add_mul]
          · calc
              _ ≤ rest.length * (unit * unit) := tail.2
              _ ≤ (rest.length + 1) * (unit * unit) := by simp [Nat.add_mul]
      | some value =>
          by_cases accepted : oracle ((value : Int) + 1) = true
          · have queryLe := queryBound value (by simp)
            have natLe : (((value : Int) + 1).toNat + 1) ≤ capValue.toNat + 1 := by omega
            have headCount : proposalCount intervals ((value : Int) + 1) modulus b ≤ unit :=
              Nat.le_trans
                (interval_list_proposal_count_bound intervals b modulus
                  ((value : Int) + 1) positiveB threeB domain (by omega))
                (Nat.mul_le_mul lengthBound natLe)
            have headSort :
                (sortMeasured (rawRefine intervals ((value : Int) + 1) modulus b)).2 ≤
                  unit * unit :=
              Nat.le_trans
                (refine_sort_comparisons_le intervals ((value : Int) + 1) modulus b)
                (Nat.mul_le_mul headCount headCount)
            simp only [proposalCost, sortCost, accepted, ite_true, List.length_cons]
            constructor
            · calc
                _ ≤ unit + rest.length * unit := Nat.add_le_add headCount tail.1
                _ = (rest.length + 1) * unit := by simp [Nat.add_mul, Nat.add_comm]
            · calc
                _ ≤ unit * unit + rest.length * (unit * unit) :=
                  Nat.add_le_add headSort tail.2
                _ = (rest.length + 1) * (unit * unit) := by simp [Nat.add_mul, Nat.add_comm]
          · simp only [proposalCost, sortCost, accepted, Bool.false_eq_true,
              ite_false, Nat.zero_add, List.length_cons]
            constructor
            · calc
                _ ≤ rest.length * unit := tail.1
                _ ≤ (rest.length + 1) * unit := by simp [Nat.add_mul]
            · calc
                _ ≤ rest.length * (unit * unit) := tail.2
                _ ≤ (rest.length + 1) * (unit * unit) := by simp [Nat.add_mul]

theorem source_observation_value_lt (population space : Nat)
    (words : SourceWords population space) (value : Nat)
    (member : some value ∈ sourceObservations population space words) :
    value < population := by
  obtain ⟨index, found⟩ := (source_observation_mem population space words value).mp member
  rw [stream_outputs_source] at found
  exact answer_in_range population _ value found

theorem source_replay_work_le (oracle : Int → Bool) (population space : Nat)
    (b : Int) (intervals : List Interval) (words : SourceWords population space)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int))
    (domain : IntervalDomain b intervals) (lengthBound : intervals.length ≤ b.toNat) :
    let unit := b.toNat * (population + 1)
    proposalWork oracle (population : Int) b (sourceObservations population space words)
      intervals ≤ recoveryTrials population * unit ∧
    sortWork oracle (population : Int) b (sourceObservations population space words)
      intervals ≤ recoveryTrials population * (unit * unit) := by
  have bounded : ∀ value, some value ∈ sourceObservations population space words →
      (value : Int) + 1 ≤ (population : Int) := by
    intro value member
    have inside := source_observation_value_lt population space words value member
    omega
  have work := replay_work_le oracle (population : Int) b (population : Int)
    (sourceObservations population space words) intervals positiveB threeB
    domain lengthBound bounded
  have lengthEq : (sourceObservations population space words).length =
      recoveryTrials population := by simp [sourceObservations]
  rw [lengthEq] at work
  simpa using work

theorem adaptive_fallback_work_le (oracle : Int → Bool) (population space fuel : Nat)
    (b : Int) (words : SourceWords population space)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int)) :
    let unit := b.toNat * (population + 1)
    let finalIntervals := (run oracle (population : Int) b (initialState b 0) fuel).state.intervals
    proposalWork oracle (population : Int) b (sourceObservations population space words)
      finalIntervals ≤ recoveryTrials population * unit ∧
    sortWork oracle (population : Int) b (sourceObservations population space words)
      finalIntervals ≤ recoveryTrials population * (unit * unit) := by
  have initialDomain := initial_state_domain b 0 positiveB
  have finalDomain := source_execution_domain (fun multiplier => oracle multiplier = true)
    (population : Int) b (run oracle (population : Int) b (initialState b 0) fuel).state
    (initialState b 0) (run oracle (population : Int) b (initialState b 0) fuel).steps
    initialDomain (run_spec oracle (population : Int) b (initialState b 0) fuel).1
  have initialLength : (initialState b 0).intervals.length ≤ b.toNat := by
    simp only [initialState, List.length_singleton]
    omega
  have finalLength := run_final_components_le_width oracle (population : Int) b
    (initialState b 0) fuel initialDomain.1 initialLength
  exact source_replay_work_le oracle population space b _ words positiveB threeB
    finalDomain.1 finalLength

/-- Input-only proposal and measured-sort bounds for both phases of the
    adaptive-first hybrid. The cap is finite but deliberately conservative. -/
theorem hybrid_whole_work_le (oracle : Int → Bool) (population space fuel : Nat)
    (b : Int) (words : SourceWords population space)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int)) :
    let adaptiveUnit := b.toNat *
      ((cap (population : Int) b fuel fuel).toNat + 1)
    let fallbackUnit := b.toNat * (population + 1)
    let first := initialState b 0
    let result := run oracle (population : Int) b first fuel
    proposalsAlong (population : Int) b first result.steps +
      proposalWork oracle (population : Int) b
        (sourceObservations population space words) result.state.intervals ≤
          fuel * adaptiveUnit + recoveryTrials population * fallbackUnit ∧
    sortComparisonsAlong (population : Int) b first result.steps +
      sortWork oracle (population : Int) b
        (sourceObservations population space words) result.state.intervals ≤
          fuel * (adaptiveUnit * adaptiveUnit) +
            recoveryTrials population * (fallbackUnit * fallbackUnit) := by
  have initialDomain := initial_state_domain b 0 positiveB
  have initialLength : (initialState b 0).intervals.length ≤ b.toNat := by
    simp only [initialState, List.length_singleton]
    omega
  have adaptive := run_work_le oracle (population : Int) b (initialState b 0)
    fuel fuel 0 positiveB threeB initialDomain initialLength
    (by simp [initialState, cap]) (by omega)
  have fallback := adaptive_fallback_work_le oracle population space fuel b words
    positiveB threeB
  exact ⟨Nat.add_le_add adaptive.1 fallback.1,
    Nat.add_le_add adaptive.2 fallback.2⟩

def mergeCost (oracle : Int → Bool) (modulus b : Int)
    (intervals : List Interval) : Option Nat → Nat
  | none => 0
  | some value =>
      if oracle ((value : Int) + 1) then
        (sortIntervals (rawRefine intervals ((value : Int) + 1) modulus b)).length
      else 0

def mergeWork (oracle : Int → Bool) (modulus b : Int) :
    List (Option Nat) → List Interval → Nat
  | [], _ => 0
  | query :: rest, intervals =>
      mergeCost oracle modulus b intervals query +
        mergeWork oracle modulus b rest (sampledStep oracle modulus b intervals query)

theorem merge_cost_le_proposal_cost (oracle : Int → Bool) (modulus b : Int)
    (intervals : List Interval) (query : Option Nat) :
    mergeCost oracle modulus b intervals query ≤
      proposalCost oracle modulus b intervals query := by
  cases query with
  | none => simp [mergeCost, proposalCost]
  | some value =>
      by_cases accepted : oracle ((value : Int) + 1) = true
      · simpa [mergeCost, proposalCost, accepted] using
          Nat.le_trans (sortIntervals_length
            (rawRefine intervals ((value : Int) + 1) modulus b)).le
            (rawRefine_length_le intervals ((value : Int) + 1) modulus b)
      · simp [mergeCost, proposalCost, accepted]

theorem merge_work_le_proposal_work (oracle : Int → Bool) (modulus b : Int)
    (observations : List (Option Nat)) (intervals : List Interval) :
    mergeWork oracle modulus b observations intervals ≤
      proposalWork oracle modulus b observations intervals := by
  induction observations generalizing intervals with
  | nil => simp [mergeWork, proposalWork]
  | cons query rest ih =>
      simp only [mergeWork, proposalWork]
      exact Nat.add_le_add (merge_cost_le_proposal_cost oracle modulus b intervals query)
        (ih (sampledStep oracle modulus b intervals query))

theorem hybrid_merge_work_le (oracle : Int → Bool) (population space fuel : Nat)
    (b : Int) (words : SourceWords population space)
    (positiveB : 0 < b) (threeB : 3 * b ≤ (population : Int)) :
    let adaptiveUnit := b.toNat *
      ((cap (population : Int) b fuel fuel).toNat + 1)
    let fallbackUnit := b.toNat * (population + 1)
    let first := initialState b 0
    let result := run oracle (population : Int) b first fuel
    mergePassesAlong (population : Int) b first result.steps +
      mergeWork oracle (population : Int) b
        (sourceObservations population space words) result.state.intervals ≤
          fuel * adaptiveUnit + recoveryTrials population * fallbackUnit := by
  have proposalBound := (hybrid_whole_work_le oracle population space fuel b words
    positiveB threeB).1
  have adaptive := mergePassesAlong_le_proposalsAlong (population : Int) b
    (initialState b 0) (run oracle (population : Int) b (initialState b 0) fuel).steps
  have fallback := merge_work_le_proposal_work oracle (population : Int) b
    (sourceObservations population space words)
    (run oracle (population : Int) b (initialState b 0) fuel).state.intervals
  exact Nat.le_trans (Nat.add_le_add adaptive fallback) proposalBound

end Cryptopals.PaddingSampledWork47
