import PaddingWholeWork47

set_option autoImplicit false

namespace Cryptopals.PaddingCandidateDescent47

open PaddingIntervals PaddingOracleHistory PaddingOracleHostMerge
open PaddingOracleSourceTrace PaddingSourceController

/-- The finite candidate set represented by the executable interval list,
    restricted to the admissible block-width range. -/
noncomputable def candidates (b : Int) (intervals : List Interval) : Finset Int := by
  classical
  exact (Finset.Ico (2 * b) (3 * b)).filter (ContainsAny intervals)

theorem candidates_card_le_width (b : Int) (intervals : List Interval) :
    (candidates b intervals).card ≤ b.toNat := by
  classical
  have subset := Finset.filter_subset (ContainsAny intervals)
    (Finset.Ico (2 * b) (3 * b))
  have bound := Finset.card_le_card subset
  simpa only [candidates, Int.card_Ico,
    show 3 * b - 2 * b = b by omega] using bound

/-- Exact finite-set semantics of one executable refinement. -/
theorem candidates_refine_iff (b modulus multiplier message : Int)
    (intervals : List Interval) (positiveB : 0 < b)
    (positiveModulus : 0 < modulus) (threeB : 3 * b ≤ modulus)
    (positiveMultiplier : 0 < multiplier) :
    message ∈ candidates b (refine intervals multiplier modulus b) ↔
      message ∈ candidates b intervals ∧
        PrefixAccepted (message * multiplier) modulus b := by
  classical
  constructor
  · intro after
    change message ∈ (Finset.Ico (2 * b) (3 * b)).filter
      (ContainsAny (refine intervals multiplier modulus b)) at after
    obtain ⟨inRange, contained⟩ := Finset.mem_filter.mp after
    have nonnegative : 0 ≤ message := by
      have range := Finset.mem_Ico.mp inRange
      omega
    have exact := (refine_exact intervals multiplier modulus b message).mp contained
    have both := (candidate_after_iff intervals multiplier modulus b message
      positiveMultiplier positiveModulus nonnegative positiveB threeB).mp exact
    exact ⟨Finset.mem_filter.mpr ⟨inRange, both.1⟩, both.2⟩
  · rintro ⟨before, accepted⟩
    change message ∈ (Finset.Ico (2 * b) (3 * b)).filter
      (ContainsAny intervals) at before
    obtain ⟨inRange, contained⟩ := Finset.mem_filter.mp before
    have nonnegative : 0 ≤ message := by
      have range := Finset.mem_Ico.mp inRange
      omega
    have exact := (candidate_after_iff intervals multiplier modulus b message
      positiveMultiplier positiveModulus nonnegative positiveB threeB).mpr
        ⟨contained, accepted⟩
    exact Finset.mem_filter.mpr ⟨inRange,
      (refine_exact intervals multiplier modulus b message).mpr exact⟩

theorem candidates_refine_subset (b modulus multiplier : Int)
    (intervals : List Interval) (positiveB : 0 < b)
    (positiveModulus : 0 < modulus) (threeB : 3 * b ≤ modulus)
    (positiveMultiplier : 0 < multiplier) :
    candidates b (refine intervals multiplier modulus b) ⊆
      candidates b intervals := by
  intro message member
  exact (candidates_refine_iff b modulus multiplier message intervals
    positiveB positiveModulus threeB positiveMultiplier).mp member |>.1

theorem candidates_refine_strict_of_rejected (b modulus multiplier : Int)
    (intervals : List Interval) (rival : Int)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (threeB : 3 * b ≤ modulus) (positiveMultiplier : 0 < multiplier)
    (inside : rival ∈ candidates b intervals)
    (rejected : ¬ PrefixAccepted (rival * multiplier) modulus b) :
    candidates b (refine intervals multiplier modulus b) ⊂
      candidates b intervals := by
  apply Finset.ssubset_iff_subset_ne.mpr
  refine ⟨candidates_refine_subset b modulus multiplier intervals
    positiveB positiveModulus threeB positiveMultiplier, ?_⟩
  intro equal
  have after : rival ∈ candidates b (refine intervals multiplier modulus b) := by
    rw [equal]
    exact inside
  exact rejected ((candidates_refine_iff b modulus multiplier rival intervals
    positiveB positiveModulus threeB positiveMultiplier).mp after).2

/-- Each recorded successful transition rejects at least one candidate that
    was still represented immediately before that transition. -/
def SeparatingTrace (modulus b : Int) (state : State) : List Step → Prop
  | [] => True
  | step :: rest =>
      (∃ rival ∈ candidates b state.intervals,
        ¬ PrefixAccepted (rival * step.multiplier) modulus b) ∧
        SeparatingTrace modulus b (nextState state step) rest

theorem source_execution_strict_descent (accepts : Int → Prop)
    (modulus b : Int) (final state : State) (steps : List Step)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : IntervalDomain b state.intervals)
    (execution : SourceExecution accepts modulus b final state steps)
    (separating : SeparatingTrace modulus b state steps) :
    (candidates b final.intervals).card + steps.length ≤
      (candidates b state.intervals).card := by
  induction steps generalizing state with
  | nil =>
    change state = final at execution
    subst final
    simp
  | cons step rest ih =>
    change _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ at execution
    obtain ⟨_, positiveHit, _, _, _, afterEq, _, later⟩ := execution
    change (∃ rival ∈ candidates b state.intervals,
      ¬ PrefixAccepted (rival * step.multiplier) modulus b) ∧
      SeparatingTrace modulus b (nextState state step) rest at separating
    obtain ⟨⟨rival, inside, rejected⟩, laterSeparating⟩ := separating
    have positiveModulus : 0 < modulus := by omega
    have strict := candidates_refine_strict_of_rejected b modulus
      step.multiplier state.intervals rival positiveB positiveModulus threeB
      positiveHit inside rejected
    have nextDomain : IntervalDomain b (nextState state step).intervals := by
      change IntervalDomain b step.after
      rw [afterEq]
      exact refine_domain b modulus step.multiplier state.intervals domain
    have nextBound := ih (nextState state step) nextDomain later
      laterSeparating
    have drop : (candidates b (nextState state step).intervals).card <
        (candidates b state.intervals).card := by
      change (candidates b step.after).card < _
      rw [afterEq]
      exact Finset.card_lt_card strict
    simp only [List.length_cons]
    omega

/-- Strict refinements can occur at most once for each admissible integer. -/
theorem source_execution_strict_steps_le_width (accepts : Int → Prop)
    (modulus b : Int) (final state : State) (steps : List Step)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : IntervalDomain b state.intervals)
    (execution : SourceExecution accepts modulus b final state steps)
    (separating : SeparatingTrace modulus b state steps) :
    steps.length ≤ b.toNat := by
  have descent := source_execution_strict_descent accepts modulus b final
    state steps positiveB threeB domain execution separating
  have width := candidates_card_le_width b state.intervals
  omega

theorem run_strict_steps_le_width (oracle : Int → Bool)
    (modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (separating : SeparatingTrace modulus b state
      (run oracle modulus b state fuel).steps) :
    (run oracle modulus b state fuel).steps.length ≤ b.toNat := by
  have execution := (run_spec oracle modulus b state fuel).1
  exact source_execution_strict_steps_le_width
    (fun multiplier => oracle multiplier = true) modulus b _ state _
    positiveB threeB domain.1 execution separating

/-- A plateau is a successful transition whose selected multiplier retains
    every currently represented finite candidate. -/
def PlateauTrace (modulus b : Int) (state : State) : List Step → Prop
  | [] => False
  | step :: rest =>
      (∀ rival ∈ candidates b state.intervals,
        PrefixAccepted (rival * step.multiplier) modulus b) ∨
        PlateauTrace modulus b (nextState state step) rest

theorem not_separating_iff_plateau (modulus b : Int) (state : State)
    (steps : List Step) :
    ¬ SeparatingTrace modulus b state steps ↔
      PlateauTrace modulus b state steps := by
  induction steps generalizing state with
  | nil => simp [SeparatingTrace, PlateauTrace]
  | cons step rest ih =>
    change ¬ ((∃ rival ∈ candidates b state.intervals,
      ¬ PrefixAccepted (rival * step.multiplier) modulus b) ∧
        SeparatingTrace modulus b (nextState state step) rest) ↔
      (∀ rival ∈ candidates b state.intervals,
        PrefixAccepted (rival * step.multiplier) modulus b) ∨
        PlateauTrace modulus b (nextState state step) rest
    constructor
    · intro notAll
      by_cases removed : ∃ rival ∈ candidates b state.intervals,
          ¬ PrefixAccepted (rival * step.multiplier) modulus b
      · right
        apply (ih (nextState state step)).mp
        intro tailSeparating
        exact notAll ⟨removed, tailSeparating⟩
      · left
        intro rival inside
        by_contra rejected
        exact removed ⟨rival, inside, rejected⟩
    · intro plateau
      rcases plateau with retained | laterPlateau
      · intro separating
        obtain ⟨⟨rival, inside, rejected⟩, _⟩ := separating
        exact rejected (retained rival inside)
      · intro separating
        exact (ih (nextState state step)).mpr laterPlateau separating.2

theorem run_more_than_width_has_plateau (oracle : Int → Bool)
    (modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (many : b.toNat < (run oracle modulus b state fuel).steps.length) :
    PlateauTrace modulus b state (run oracle modulus b state fuel).steps := by
  apply (not_separating_iff_plateau modulus b state _).mp
  intro separating
  have count := run_strict_steps_le_width oracle modulus b state fuel
    positiveB threeB domain separating
  omega

/-- With an honest Boolean law and a surviving true candidate, every strictly
    separating successful transition consumes one of at most `b-1` rivals. -/
theorem run_honest_strict_steps_lt_width (oracle : Int → Bool)
    (message modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (initialCandidate : message ∈ candidates b state.intervals)
    (separating : SeparatingTrace modulus b state
      (run oracle modulus b state fuel).steps) :
    (run oracle modulus b state fuel).steps.length < b.toNat := by
  classical
  have initialParts : message ∈ (Finset.Ico (2 * b) (3 * b)).filter
      (ContainsAny state.intervals) := initialCandidate
  obtain ⟨range, inside⟩ := Finset.mem_filter.mp initialParts
  have nonnegative : 0 ≤ message := by
    have bounds := Finset.mem_Ico.mp range
    omega
  have positiveModulus : 0 < modulus := by omega
  have source := (run_spec oracle modulus b state fuel).1
  have trueSource := source_execution_transport
    (fun multiplier => oracle multiplier = true)
    (fun multiplier => PrefixAccepted (message * multiplier) modulus b)
    modulus b _ state _ honest source
  have preserved := source_execution_preserves message modulus b _ state _
    nonnegative positiveModulus positiveB threeB inside trueSource
  have finalCandidate : message ∈ candidates b
      (run oracle modulus b state fuel).state.intervals :=
    Finset.mem_filter.mpr ⟨range, preserved⟩
  have finalPositive : 0 < (candidates b
      (run oracle modulus b state fuel).state.intervals).card :=
    Finset.card_pos.mpr ⟨message, finalCandidate⟩
  have descent := source_execution_strict_descent
    (fun multiplier => oracle multiplier = true) modulus b _ state _
    positiveB threeB domain.1 source separating
  have initialWidth := candidates_card_le_width b state.intervals
  omega

theorem run_honest_width_steps_has_plateau (oracle : Int → Bool)
    (message modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (initialCandidate : message ∈ candidates b state.intervals)
    (many : b.toNat ≤ (run oracle modulus b state fuel).steps.length) :
    PlateauTrace modulus b state (run oracle modulus b state fuel).steps := by
  apply (not_separating_iff_plateau modulus b state _).mp
  intro separating
  have few := run_honest_strict_steps_lt_width oracle message modulus b
    state fuel positiveB threeB domain honest initialCandidate separating
  omega

end Cryptopals.PaddingCandidateDescent47
