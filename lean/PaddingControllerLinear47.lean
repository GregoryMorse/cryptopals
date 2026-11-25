import PaddingPeriodicScan47
import PaddingPeriodicWalk47
import PaddingSourceController
import Mathlib.Data.Nat.Init
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingControllerLinear47

open PaddingIntervals PaddingOracleHistory PaddingOracleSourceTrace
  PaddingPeriodicSeparation47 PaddingPeriodicScan47 PaddingPeriodicWalk47
  PaddingSourceController

theorem readout_none_of_many (intervals : List PaddingIntervals.Interval)
    (many : 1 < intervals.length) : readout intervals = none := by
  cases result : readout intervals with
  | none => rfl
  | some value =>
      have singleton := readout_some intervals value result
      rw [singleton] at many
      simp at many

theorem choose_multiinterval_eq_linear
    (oracle : Int → Bool) (modulus b : Int) (state : State)
    (previous : Int) (fuel : Nat)
    (hasPrevious : state.previous = some previous)
    (many : 1 < state.intervals.length) :
    choose oracle modulus b state fuel = linear oracle (previous + 1) fuel := by
  cases intervals : state.intervals with
  | nil => simp [intervals] at many
  | cons first rest =>
      cases rest with
      | nil => simp [intervals] at many
      | cons second tail =>
          simp [choose, hasPrevious, intervals]

/-- The controller's multi-interval selector returns an accepted query no
later than any accepted witness still inside its finite query budget. -/
theorem choose_multiinterval_finds_before_witness
    (oracle : Int → Bool) (modulus b : Int) (state : State)
    (previous witness : Int) (fuel : Nat)
    (hasPrevious : state.previous = some previous)
    (many : 1 < state.intervals.length)
    (within : previous + 1 ≤ witness ∧
      witness < previous + 1 + (fuel : Int))
    (accepted : oracle witness = true) :
    ∃ hit,
      (choose oracle modulus b state fuel).answer = some hit ∧
      previous + 1 ≤ hit ∧ hit ≤ witness ∧
      oracle hit = true ∧ 0 < (choose oracle modulus b state fuel).calls := by
  obtain ⟨hit, found, lower, upper, hitAccepted⟩ :=
    scan_finds_before_witness oracle (previous + 1) witness fuel within accepted
  have props := PaddingSourceScan.found_properties oracle (previous + 1)
    (previous + 1 + (fuel : Int) - 1) hit fuel found
  have positiveCalls : 0 < (PaddingSourceScan.scan oracle (previous + 1)
      (previous + 1 + (fuel : Int) - 1) fuel).calls := by
    have exactCalls := props.2.2.2.1
    omega
  rw [choose_multiinterval_eq_linear oracle modulus b state previous fuel
    hasPrevious many]
  exact ⟨hit, found, lower, upper, hitAccepted, positiveCalls⟩

theorem choose_multiinterval_hit_calls
    (oracle : Int → Bool) (modulus b : Int) (state : State)
    (previous hit : Int) (fuel : Nat)
    (hasPrevious : state.previous = some previous)
    (many : 1 < state.intervals.length)
    (found : (choose oracle modulus b state fuel).answer = some hit) :
    previous + 1 ≤ hit ∧
      (choose oracle modulus b state fuel).calls = (hit - previous).toNat := by
  rw [choose_multiinterval_eq_linear oracle modulus b state previous fuel
    hasPrevious many] at found ⊢
  have detail := PaddingSourceScan.found_properties oracle (previous + 1)
    (previous + 1 + (fuel : Int) - 1) hit fuel found
  have same : hit - (previous + 1) + 1 = hit - previous := by omega
  exact ⟨detail.1, by simpa only [linear, same] using detail.2.2.2.1⟩

/-- On a multi-interval state, the executable controller really takes the
linear hit and recurses with exactly the calls spent removed from its budget. -/
theorem run_multiinterval_step
    (oracle : Int → Bool) (modulus b : Int) (state : State)
    (previous witness : Int) (budget : Nat)
    (hasPrevious : state.previous = some previous)
    (many : 1 < state.intervals.length)
    (positiveStart : 0 < previous + 1)
    (within : previous + 1 ≤ witness ∧
      witness < previous + 1 + ((budget + 1 : Nat) : Int))
    (accepted : oracle witness = true) :
    ∃ hit,
      (choose oracle modulus b state (budget + 1)).answer = some hit ∧
      previous + 1 ≤ hit ∧ hit ≤ witness ∧
      let selection := choose oracle modulus b state (budget + 1)
      let step := selectedStep modulus b state selection hit
      (run oracle modulus b state (budget + 1)).steps =
        step :: (run oracle modulus b (nextState state step)
          (budget + 1 - selection.calls)).steps ∧
      (nextState state step).previous = some hit := by
  obtain ⟨hit, found, lower, upper, _, progress⟩ :=
    choose_multiinterval_finds_before_witness oracle modulus b state previous
      witness (budget + 1) hasPrevious many within accepted
  have positiveHit : 0 < hit := by omega
  have noReadout := readout_none_of_many state.intervals many
  refine ⟨hit, found, lower, upper, ?_, ?_⟩
  · simp only [run, noReadout, found, dite_eq_left positiveHit,
      dite_eq_left progress]
  · rfl

/-- While the controller remains in the multi-interval branch, it cannot
skip an accepted witness inside the available query budget. It either visits
that witness or first transitions to at most one interval. -/
theorem run_reaches_witness_or_leaves_many
    (oracle : Int → Bool) (modulus b witness : Int) (fuel : Nat)
    (accepted : oracle witness = true) :
    ∀ (state : State) (previous : Int),
      state.previous = some previous →
      1 < state.intervals.length →
      0 < previous + 1 →
      (previous + 1 ≤ witness ∧
        witness < previous + 1 + (fuel : Int)) →
      (∃ step ∈ (run oracle modulus b state fuel).steps,
        step.multiplier = witness) ∨
      (∃ step ∈ (run oracle modulus b state fuel).steps,
        step.after.length ≤ 1) := by
  induction fuel using Nat.strong_induction_on with
  | h fuel ih =>
      intro state previous hasPrevious many positiveStart within
      cases fuel with
      | zero => omega
      | succ budget =>
          obtain ⟨hit, found, lower, upper, stepEq, nextPrevious⟩ :=
            run_multiinterval_step oracle modulus b state previous witness budget
              hasPrevious many positiveStart within accepted
          let selection := choose oracle modulus b state (budget + 1)
          let step := selectedStep modulus b state selection hit
          have callDetail := choose_multiinterval_hit_calls oracle modulus b state
            previous hit (budget + 1) hasPrevious many found
          have callsInt : (selection.calls : Int) = hit - previous := by
            rw [callDetail.2]
            omega
          have callsWithin : selection.calls ≤ budget + 1 := by
            dsimp [selection]
            rw [choose_multiinterval_eq_linear oracle modulus b state previous
              (budget + 1) hasPrevious many]
            exact (linear_spec oracle (previous + 1) (budget + 1)).1
          have remaining : budget + 1 - selection.calls < budget + 1 := by omega
          by_cases hitWitness : hit = witness
          · left
            refine ⟨step, ?_, ?_⟩
            · rw [stepEq]
              exact List.mem_cons_self
            · exact hitWitness
          · by_cases small : step.after.length ≤ 1
            · right
              refine ⟨step, ?_, small⟩
              rw [stepEq]
              exact List.mem_cons_self
            · have nextMany : 1 < (nextState state step).intervals.length := by
                dsimp [nextState]
                omega
              have nextWithin : hit + 1 ≤ witness ∧
                  witness < hit + 1 +
                    ((budget + 1 - selection.calls : Nat) : Int) := by omega
              have later := ih (budget + 1 - selection.calls) remaining
                (nextState state step) hit nextPrevious nextMany (by omega)
                nextWithin
              rcases later with ⟨laterStep, member, equal⟩ |
                ⟨laterStep, member, smallLater⟩
              · left
                refine ⟨laterStep, ?_, equal⟩
                rw [stepEq]
                exact List.mem_cons_of_mem _ member
              · right
                refine ⟨laterStep, ?_, smallLater⟩
                rw [stepEq]
                exact List.mem_cons_of_mem _ member

theorem source_step_has_exact_refinement
    (accepts : Int → Prop) (modulus b : Int)
    (final initial : State) (steps : List Step)
    (execution : SourceExecution accepts modulus b final initial steps)
    (target : Step) (member : target ∈ steps) :
    ∃ before : List Interval,
      target.after = PaddingOracleHostMerge.refine before target.multiplier
        modulus b := by
  induction steps generalizing initial with
  | nil => simp at member
  | cons first rest ih =>
      obtain ⟨_, _, _, _, _, after, _, tail⟩ := execution
      simp only [List.mem_cons] at member
      rcases member with same | later
      · subst target
        exact ⟨initial.intervals, after⟩
      · exact ih (nextState initial first) tail later

/-- A full-period multi-interval controller run either records a step whose
exact refinement excludes a fixed rival, or transitions to the single-interval
branch first. Earlier accepted plateau hits do not obstruct this statement. -/
theorem run_periodic_eliminates_or_leaves_many
    (message rival inverse modulus b previous : Int) (state : State)
    (hasPrevious : state.previous = some previous)
    (many : 1 < state.intervals.length)
    (positiveStart : 0 < previous + 1)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ modulus)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalRival : 0 ≤ rival ∧ rival < modulus)
    (different : message ≠ rival)
    (inverseLaw : (message * inverse) % modulus = 1) :
    let oracle := fun query => decide (PrefixAccepted (message * query) modulus b)
    (∃ step ∈ (run oracle modulus b state modulus.toNat).steps,
      ¬ ContainsAny step.after rival) ∨
    (∃ step ∈ (run oracle modulus b state modulus.toNat).steps,
      step.after.length ≤ 1) := by
  let oracle := fun query => decide (PrefixAccepted (message * query) modulus b)
  obtain ⟨witness, lower, upper, accepted, rejected⟩ :=
    separating_query_exists_in_every_period message rival inverse modulus b
      (previous + 1) largeB even wide canonicalMessage canonicalRival different
      inverseLaw
  have castModulus : (modulus.toNat : Int) = modulus := by omega
  have reached := run_reaches_witness_or_leaves_many oracle modulus b witness
    modulus.toNat (by simpa [oracle] using accepted)
    state previous hasPrevious many positiveStart
    (by rw [castModulus]; exact ⟨lower, upper⟩)
  rcases reached with ⟨step, member, atWitness⟩ |
    ⟨step, member, small⟩
  · left
    have execution := (run_spec oracle modulus b state modulus.toNat).1
    obtain ⟨before, after⟩ := source_step_has_exact_refinement
      (fun query => oracle query = true) modulus b
      (run oracle modulus b state modulus.toNat).state state
      (run oracle modulus b state modulus.toNat).steps execution step member
    refine ⟨step, member, ?_⟩
    rw [after, atWitness]
    exact rejecting_refinement_excludes_rival before rival witness modulus b
      (by omega) (by omega) canonicalRival.1 (by omega) (by omega) rejected
  · exact Or.inr ⟨step, member, small⟩

end Cryptopals.PaddingControllerLinear47
