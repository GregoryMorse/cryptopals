import PaddingLinearReachabilityBoundary47
import PaddingMultiplierProgress47

set_option autoImplicit false

namespace Cryptopals.PaddingReachedHistory47

open PaddingIntervals PaddingOracleHistory PaddingOracleSourceTrace
open PaddingSourceController PaddingMultiplierProgress47
open PaddingLinearReachabilityBoundary47
open PaddingLinearSelectorFamily47

/-- A source trace records precisely the successful multipliers which refine
    its final interval list. -/
theorem source_trace_represents (accepts : Int → Prop)
    (modulus b : Int) (initial final : State) (steps : List Step)
    (history : List Int) (positiveB : 0 < b)
    (width : 3 * b ≤ modulus)
    (represented : Represents initial.intervals history modulus b)
    (source : SourceExecution accepts modulus b final initial steps) :
    Represents final.intervals
      ((steps.map Step.multiplier).reverse ++ history) modulus b := by
  induction steps generalizing initial history with
  | nil =>
      simp only [SourceExecution] at source
      subst final
      simpa using represented
  | cons first rest ih =>
      rcases source with ⟨_, positive, _, _, _, refined, _, restSource⟩
      have nextRep : Represents (nextState initial first).intervals
          (first.multiplier :: history) modulus b := by
        change Represents first.after (first.multiplier :: history) modulus b
        rw [refined]
        exact PaddingOracleHostMerge.refine_represents initial.intervals
          history first.multiplier modulus b positive (by omega)
          positiveB width represented
      have result := ih (nextState initial first) (first.multiplier :: history)
        nextRep restSource
      simpa only [List.map_cons, List.reverse_cons, List.append_assoc,
        List.singleton_append] using result

/-- If a strictly increasing successful trace ends below b, all its
    successful multipliers lie below b. -/
theorem strict_trace_hits_below_threshold (accepts : Int → Prop)
    (modulus b threshold : Int) (initial final : State) (steps : List Step)
    (strict : StrictStepMultipliers initial.previous steps)
    (source : SourceExecution accepts modulus b final initial steps)
    (below : ∀ value, final.previous = some value → value < threshold) :
    ∀ step ∈ steps, step.multiplier < threshold := by
  induction steps generalizing initial with
  | nil =>
      intro step member
      cases member
  | cons first rest ih =>
      rcases strict with ⟨_, strictRest⟩
      rcases source with ⟨_, _, _, _, _, _, _, sourceRest⟩
      have smallRest := ih (nextState initial first) strictRest sourceRest
      intro step member
      rcases List.mem_cons.mp member with same | tail
      · subst step
        cases rest with
        | nil =>
            change nextState initial first = final at sourceRest
            have previous : final.previous = some first.multiplier := by
              rw [← sourceRest]
              rfl
            exact below first.multiplier previous
        | cons second more =>
            have firstLess : first.multiplier < second.multiplier :=
              strictRest.1 first.multiplier rfl
            have secondSmall := smallRest second (by simp)
            omega
      · exact smallRest step tail

theorem strict_trace_hits_below_final (accepts : Int → Prop)
    (modulus b : Int) (initial final : State) (steps : List Step)
    (strict : StrictStepMultipliers initial.previous steps)
    (source : SourceExecution accepts modulus b final initial steps)
    (below : ∀ value, final.previous = some value → value < b) :
    ∀ step ∈ steps, step.multiplier < b :=
  strict_trace_hits_below_threshold accepts modulus b b initial final steps
    strict source below

theorem source_hits_positive_accepted (accepts : Int → Prop)
    (modulus b : Int) (initial final : State) (steps : List Step)
    (source : SourceExecution accepts modulus b final initial steps) :
    ∀ step ∈ steps, 0 < step.multiplier ∧ accepts step.multiplier := by
  induction steps generalizing initial with
  | nil =>
      intro step member
      cases member
  | cons first rest ih =>
      rcases source with ⟨_, positive, _, _, accepted, _, _, restSource⟩
      intro step member
      rcases List.mem_cons.mp member with same | tail
      · subst step
        exact ⟨positive, accepted⟩
      · exact ih (nextState initial first) restSource step tail

/-- The long-run pair cannot be the final state of an actual, exactly
    represented controller trace whose final multiplier is below b. -/
theorem run_cannot_end_pair_below_edge (b previous : Int)
    (initial : State) (fuel : Nat) (positiveB : 0 < b)
    (domain : StateDomain b initial)
    (represented : Represents initial.intervals [] (256 * b) b)
    (endPrevious : (run (honestOracle b) (256 * b) b initial fuel).state.previous =
      some previous)
    (below : previous < b) :
    (run (honestOracle b) (256 * b) b initial fuel).state.intervals ≠
      (pairState b previous).intervals := by
  intro equal
  let report := run (honestOracle b) (256 * b) b initial fuel
  have source : SourceExecution
      (fun multiplier => honestOracle b multiplier = true)
      (256 * b) b report.state initial report.steps :=
    (run_spec (honestOracle b) (256 * b) b initial fuel).1
  have strict : StrictStepMultipliers initial.previous report.steps :=
    run_strict_multipliers (honestOracle b) (256 * b) b initial fuel
      positiveB (by omega) domain
  have allBelow : ∀ step ∈ report.steps, step.multiplier < b :=
    strict_trace_hits_below_final _ _ _ initial report.state report.steps
      strict source (by
        intro value previousEq
        rw [endPrevious] at previousEq
        cases Option.some.inj previousEq
        exact below)
  have allPositiveAccepted : ∀ step ∈ report.steps,
      0 < step.multiplier ∧ honestOracle b step.multiplier = true :=
    source_hits_positive_accepted _ _ _ initial report.state report.steps source
  have finalRep : Represents report.state.intervals
      (report.steps.map Step.multiplier).reverse (256 * b) b := by
    simpa using source_trace_represents _ _ _ initial report.state
      report.steps [] positiveB (by omega) represented source
  have smallHistory : ∀ multiplier ∈ (report.steps.map Step.multiplier).reverse,
      0 < multiplier ∧ multiplier < b ∧ honestOracle b multiplier = true := by
    intro multiplier member
    have mapped : multiplier ∈ report.steps.map Step.multiplier := by
      simpa using member
    obtain ⟨step, stepMember, stepEq⟩ := List.mem_map.mp mapped
    subst multiplier
    exact ⟨(allPositiveAccepted step stepMember).1,
      allBelow step stepMember,
      (allPositiveAccepted step stepMember).2⟩
  exact lower_bound_pair_not_small_history b previous positiveB
    ⟨(report.steps.map Step.multiplier).reverse,
      by rw [← equal]; exact finalRep, smallHistory⟩

theorem run_from_initial_cannot_end_pair_below_edge (b previous : Int)
    (initial : State) (fuel : Nat) (positiveB : 0 < b)
    (domain : StateDomain b initial)
    (initialIntervals : initial.intervals = [(2 * b, 3 * b - 1)])
    (endPrevious : (run (honestOracle b) (256 * b) b initial fuel).state.previous =
      some previous)
    (below : previous < b) :
    (run (honestOracle b) (256 * b) b initial fuel).state.intervals ≠
      (pairState b previous).intervals := by
  apply run_cannot_end_pair_below_edge b previous initial fuel positiveB domain
  · rw [initialIntervals]
    exact initial_represents (256 * b) b
  · exact endPrevious
  · exact below

end Cryptopals.PaddingReachedHistory47
