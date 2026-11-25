import PaddingAdaptiveProgressConditional47
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingSelectorPlateauWitness47

open PaddingIntervals PaddingOracleHistory PaddingOracleSourceTrace
open PaddingSourceController PaddingCandidateDescent47

def fixtureOracle (multiplier : Int) : Bool :=
  let residue := (21 * multiplier) % 58
  decide (16 ≤ residue) && decide (residue < 24)

theorem fixture_oracle_honest (multiplier : Int) :
    fixtureOracle multiplier = true ↔
      PrefixAccepted (21 * multiplier) 58 8 := by
  simp [fixtureOracle, PrefixAccepted, Bool.and_eq_true]

def fixtureStart : State := initialState 8 0

def fixtureFirstSelection : PaddingSourceSingle.Search :=
  choose fixtureOracle 58 8 fixtureStart 2000

theorem fixture_first_hit : fixtureFirstSelection.answer = some 12 := by
  decide

theorem fixture_first_progress : 0 < fixtureFirstSelection.calls := by
  decide

def fixtureState : State :=
  nextState fixtureStart
    (selectedStep 58 8 fixtureStart fixtureFirstSelection 12)

theorem fixture_state_intervals :
    fixtureState.intervals = [(16, 16), (21, 21)] := by
  decide

theorem fixture_state_previous : fixtureState.previous = some 12 := by
  decide

theorem fixture_state_domain : StateDomain 8 fixtureState := by
  rw [StateDomain, fixture_state_intervals, fixture_state_previous]
  constructor
  · intro interval member
    simp only [List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with same | same
    · subst interval; decide
    · subst interval; decide
  · intro previous equal
    simp only [Option.some.injEq] at equal
    omega

theorem fixture_candidates :
    candidates 8 fixtureState.intervals = {16, 21} := by
  classical
  rw [fixture_state_intervals]
  apply Finset.ext
  intro rival
  simp [candidates, ContainsAny, Contains]
  omega

theorem fixture_second_hit :
    (choose fixtureOracle 58 8 fixtureState 2000).answer = some 23 := by
  decide

/-- The honest selector can choose a hit that retains every candidate. This
reachable finite witness refutes any unconditional no-plateau premise. -/
theorem fixture_second_hit_is_plateau :
    ∀ rival ∈ candidates 8 fixtureState.intervals,
      PrefixAccepted (rival * 23) 58 8 := by
  rw [fixture_candidates]
  intro rival member
  have alternatives : rival = 16 ∨ rival = 21 := by
    simpa using member
  rcases alternatives with same | same
  · subst rival
    norm_num [PrefixAccepted]
  · subst rival
    norm_num [PrefixAccepted]

theorem reachable_honest_plateau :
    fixtureFirstSelection.answer = some 12 ∧
    0 < fixtureFirstSelection.calls ∧
    StateDomain 8 fixtureState ∧
    21 ∈ candidates 8 fixtureState.intervals ∧
    (choose fixtureOracle 58 8 fixtureState 2000).answer = some 23 ∧
    (∀ rival ∈ candidates 8 fixtureState.intervals,
      PrefixAccepted (rival * 23) 58 8) := by
  have retained : 21 ∈ candidates 8 fixtureState.intervals := by
    rw [fixture_candidates]
    simp
  exact ⟨fixture_first_hit, fixture_first_progress, fixture_state_domain, retained,
    fixture_second_hit, fixture_second_hit_is_plateau⟩

theorem universal_selector_separation_false :
    ¬ (∀ state : State,
      StateDomain 8 state →
      21 ∈ candidates 8 state.intervals →
      (choose fixtureOracle 58 8 state 2000).answer = some 23 →
      ∃ rival ∈ candidates 8 state.intervals,
        ¬ PrefixAccepted (rival * 23) 58 8) := by
  intro universal
  have retained : 21 ∈ candidates 8 fixtureState.intervals := by
    rw [fixture_candidates]
    simp
  obtain ⟨rival, member, rejected⟩ := universal fixtureState
    fixture_state_domain retained fixture_second_hit
  exact rejected (fixture_second_hit_is_plateau rival member)

end Cryptopals.PaddingSelectorPlateauWitness47
