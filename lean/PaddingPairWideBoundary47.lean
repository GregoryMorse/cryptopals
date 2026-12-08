import PaddingReachedHistory47

set_option autoImplicit false

namespace Cryptopals.PaddingPairWideBoundary47

open PaddingIntervals PaddingLinearSelectorFamily47
open PaddingLinearReachabilityBoundary47
open PaddingOracleHistory PaddingOracleSourceTrace
open PaddingSourceController PaddingMultiplierProgress47
open PaddingReachedHistory47

/-- Before the large wraparound window, simultaneous acceptance of the two
    separated messages forces a multiplier back into the first small band. -/
theorem pair_hit_below_wide_edge (b multiplier : Int)
    (_positiveB : 0 < b) (positiveMultiplier : 0 < multiplier)
    (beforeEdge : 2 * multiplier ≤ 255 * b)
    (firstAccepted : PrefixAccepted ((2 * b + 1) * multiplier) (256 * b) b)
    (secondAccepted : PrefixAccepted ((2 * b + 3) * multiplier) (256 * b) b) :
    multiplier < b := by
  let first := ((2 * b + 1) * multiplier) % (256 * b)
  let second := ((2 * b + 3) * multiplier) % (256 * b)
  have firstBounds : 2 * b ≤ first ∧ first < 3 * b := firstAccepted
  have secondBounds : 2 * b ≤ second ∧ second < 3 * b := secondAccepted
  have same : second = (first + 2 * multiplier) % (256 * b) := by
    dsimp [first, second]
    calc
      ((2 * b + 3) * multiplier) % (256 * b) =
          ((2 * b + 1) * multiplier + 2 * multiplier) % (256 * b) := by
            congr 1
            ring
      _ = (((2 * b + 1) * multiplier) % (256 * b) +
          2 * multiplier) % (256 * b) := by
            simp only [Int.add_emod, Int.emod_emod]
  by_cases noWrap : first + 2 * multiplier < 256 * b
  · have reduced : (first + 2 * multiplier) % (256 * b) =
        first + 2 * multiplier :=
      Int.emod_eq_of_lt (by omega) noWrap
    rw [reduced] at same
    omega
  · have lower : 0 ≤ first + 2 * multiplier - 256 * b := by omega
    have upper : first + 2 * multiplier - 256 * b < 256 * b := by omega
    have reduced : (first + 2 * multiplier) % (256 * b) =
        first + 2 * multiplier - 256 * b := by
      conv_lhs => rw [show first + 2 * multiplier =
        (first + 2 * multiplier - 256 * b) + (256 * b) by ring]
      rw [Int.add_emod]
      simp [Int.emod_eq_of_lt lower upper]
    rw [reduced] at same
    omega

theorem pair_hit_below_wide_edge_retains_anchor (b multiplier : Int)
    (positiveB : 0 < b) (positiveMultiplier : 0 < multiplier)
    (beforeEdge : 2 * multiplier ≤ 255 * b)
    (firstAccepted : PrefixAccepted ((2 * b + 1) * multiplier) (256 * b) b)
    (secondAccepted : PrefixAccepted ((2 * b + 3) * multiplier) (256 * b) b) :
    PrefixAccepted ((2 * b) * multiplier) (256 * b) b := by
  have small := pair_hit_below_wide_edge b multiplier positiveB
    positiveMultiplier beforeEdge firstAccepted secondAccepted
  exact small_true_hit_accepts_anchor b multiplier positiveB
    positiveMultiplier small (by
      have accepted := firstAccepted
      unfold PrefixAccepted at accepted
      simpa only [honestOracle, Bool.and_eq_true, decide_eq_true_eq] using
        accepted)

/-- The explicit long-run pair cannot arise from the actual full-prefix
    initial state before the separated residues reach the large wrap window. -/
theorem run_from_initial_cannot_end_pair_before_wrap (b previous : Int)
    (initial : State) (fuel : Nat) (largeB : 3 < b)
    (domain : StateDomain b initial)
    (initialIntervals : initial.intervals = [(2 * b, 3 * b - 1)])
    (endPrevious : (run (honestOracle b) (256 * b) b initial fuel).state.previous =
      some previous)
    (beforeEdge : 2 * previous ≤ 255 * b) :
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
      (by omega) (by omega) domain
  have allBelow : ∀ step ∈ report.steps, step.multiplier < previous + 1 :=
    strict_trace_hits_below_threshold _ _ _ (previous + 1)
      initial report.state report.steps
      strict source (by
        intro value previousEq
        rw [endPrevious] at previousEq
        cases Option.some.inj previousEq
        omega)
  have allPositiveAccepted : ∀ step ∈ report.steps,
      0 < step.multiplier ∧ honestOracle b step.multiplier = true :=
    source_hits_positive_accepted _ _ _ initial report.state report.steps source
  have finalRep : Represents report.state.intervals
      (report.steps.map Step.multiplier).reverse (256 * b) b := by
    have initialRep : Represents initial.intervals [] (256 * b) b := by
      rw [initialIntervals]
      exact initial_represents (256 * b) b
    simpa using source_trace_represents _ _ _ initial report.state
      report.steps [] (by omega) (by omega) initialRep source
  have secondInPair : ContainsAny (pairState b previous).intervals
      (2 * b + 3) := by
    refine ⟨(2 * b + 3, 2 * b + 3), ?_, ?_⟩
    · simp [pairState]
    · simp [Contains]
  have secondIn : ContainsAny report.state.intervals (2 * b + 3) := by
    rw [equal]
    exact secondInPair
  have secondMatches : Matches (report.steps.map Step.multiplier).reverse
      (2 * b + 3) (256 * b) b :=
    ((finalRep (2 * b + 3) (by omega)).mp secondIn).2
  have smallHistory : ∀ multiplier ∈ (report.steps.map Step.multiplier).reverse,
      0 < multiplier ∧ multiplier < b ∧ honestOracle b multiplier = true := by
    intro multiplier member
    have mapped : multiplier ∈ report.steps.map Step.multiplier := by
      simpa using member
    obtain ⟨step, stepMember, stepEq⟩ := List.mem_map.mp mapped
    subst multiplier
    have actual := allPositiveAccepted step stepMember
    have firstAccepted : PrefixAccepted
        ((2 * b + 1) * step.multiplier) (256 * b) b := by
      unfold PrefixAccepted
      simpa only [honestOracle, Bool.and_eq_true, decide_eq_true_eq] using
        actual.2
    have secondAccepted : PrefixAccepted
        ((2 * b + 3) * step.multiplier) (256 * b) b :=
      secondMatches step.multiplier (by
        simpa using (List.mem_map.mpr ⟨step, stepMember, rfl⟩ :
          step.multiplier ∈ report.steps.map Step.multiplier))
    have small := pair_hit_below_wide_edge b step.multiplier
      (by omega) actual.1 (by have bound := allBelow step stepMember; omega)
      firstAccepted secondAccepted
    exact ⟨actual.1, small, actual.2⟩
  exact lower_bound_pair_not_small_history b previous (by omega)
    ⟨(report.steps.map Step.multiplier).reverse,
      by rw [← equal]; exact finalRep, smallHistory⟩

/-- The pre-wrap restriction cannot be removed by a pointwise argument:
    this later multiplier accepts both pair values but rejects the anchor.
    It is not asserted to be selected by the executable controller. -/
theorem post_wrap_pair_and_missing_anchor :
    PrefixAccepted (513 * 32833) 65536 256 ∧
    PrefixAccepted (515 * 32833) 65536 256 ∧
    ¬ PrefixAccepted (512 * 32833) 65536 256 := by
  norm_num [PrefixAccepted]

end Cryptopals.PaddingPairWideBoundary47
