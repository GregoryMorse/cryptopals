import LllCompactTrace62
import LllInputHeight62

set_option autoImplicit false

/-! Structural work accounting for the compact trace checker. The units
are emitted row operations, inspected list positions, and replayed row
operations. Integer bit costs belong to a separate model. -/
namespace Cryptopals.LllCompactTraceWork62

open LllReductionState62 LllTraceArrayBridge62 LllArrayLattice62
open LllCompleteReduction62 (reduceIndependent)
open LllRowReplay62 (Step)
open LllCompactTrace62 (check outerVisits)

/-- A positional comparison charges the first mismatching or terminal
position. The untrusted tail is never traversed after that position. -/
def compare (supplied expected : List Step) : Bool × Nat :=
  match supplied, expected with
  | [], [] => (true, 1)
  | first :: remaining, expectedFirst :: expectedRemaining =>
    if first = expectedFirst then
      let tail := compare remaining expectedRemaining
      (tail.1, tail.2 + 1)
    else (false, 1)
  | _, _ => (false, 1)

theorem compare_true_iff (supplied expected : List Step) :
    (compare supplied expected).1 = true ↔ supplied = expected := by
  induction expected generalizing supplied with
  | nil => cases supplied <;> simp [compare]
  | cons expectedFirst expectedRemaining ih =>
    cases supplied with
    | nil => simp [compare]
    | cons first remaining =>
      by_cases same : first = expectedFirst
      · subst first
        simpa [compare] using ih remaining
      · simp [compare, same, List.cons.injEq]

theorem compare_inspections_bound (supplied expected : List Step) :
    (compare supplied expected).2 ≤ expected.length + 1 := by
  induction expected generalizing supplied with
  | nil => cases supplied <;> simp [compare]
  | cons expectedFirst expectedRemaining ih =>
    cases supplied with
    | nil => simp [compare]
    | cons first remaining =>
      by_cases same : first = expectedFirst
      · simpa [compare, same] using Nat.add_le_add_right (ih remaining) 1
      · simp [compare, same]

theorem compare_self (steps : List Step) : compare steps steps = (true, steps.length + 1) := by
  induction steps with
  | nil => rfl
  | cons first remaining ih => simp [compare, ih]

theorem compare_extra_suffix (expected suffix : List Step) (nonempty : suffix ≠ []) :
    compare (expected ++ suffix) expected = (false, expected.length + 1) := by
  induction expected with
  | nil => cases suffix <;> simp_all [compare]
  | cons first remaining ih => simp [compare, ih]

structure Report (m n : Nat) where
  result : Option ((Fin m → Fin n → Int) × Nat)
  emittedSteps : Nat
  inspections : Nat
  replayedSteps : Nat

/-- Count the compact comparison and its accepted replay while returning
the same mathematical result as the reference checker. -/
def checkWithWork {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (steps : List Step) :
    Report m n :=
  let expected := sourceSteps basis independent
  let comparison := compare steps expected
  if comparison.1 then
    ⟨some (vectors m n (LllRowReplay62.replay (array basis) steps), outerVisits m 1 steps),
      expected.length, comparison.2, steps.length⟩
  else ⟨none, expected.length, comparison.2, 0⟩

theorem check_with_work_result {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (steps : List Step) :
    (checkWithWork basis independent steps).result = check basis independent steps := by
  by_cases same : steps = sourceSteps basis independent
  · simp [checkWithWork, check, same, compare_self]
  · have different : (compare steps (sourceSteps basis independent)).1 = false :=
      Bool.eq_false_of_not_eq_true (fun h => same ((compare_true_iff _ _).mp h))
    simp [checkWithWork, check, same, different]

theorem rejected_trace_replays_zero {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (steps : List Step)
    (different : steps ≠ sourceSteps basis independent) :
    (checkWithWork basis independent steps).replayedSteps = 0 := by
  have fails : (compare steps (sourceSteps basis independent)).1 = false :=
    Bool.eq_false_of_not_eq_true (fun h => different ((compare_true_iff _ _).mp h))
  simp [checkWithWork, fails]

theorem accepted_trace_inspections {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    let steps := sourceSteps basis independent
    let report := checkWithWork basis independent steps
    report.inspections = steps.length + 1 ∧ report.replayedSteps = steps.length := by
  simp [checkWithWork, compare_self]

theorem work_bounded_by_source_steps {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (steps : List Step) :
    let expected := sourceSteps basis independent
    let report := checkWithWork basis independent steps
    report.emittedSteps = expected.length ∧
      report.inspections ≤ expected.length + 1 ∧ report.replayedSteps ≤ expected.length := by
  have inspections := compare_inspections_bound steps (sourceSteps basis independent)
  by_cases same : steps = sourceSteps basis independent
  · subst steps
    simp [checkWithWork, compare_self]
  · have fails : (compare steps (sourceSteps basis independent)).1 = false :=
      Bool.eq_false_of_not_eq_true (fun h => same ((compare_true_iff _ _).mp h))
    simpa [checkWithWork, fails] using inspections

/-- A bound in the trusted dimensions and input entry height, uniform
over every supplied compact trace. The final sum uses the three
structural units defined in this module. -/
theorem polynomial_trace_work_bound {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (steps : List Step)
    (height : Nat) (entries : ∀ row column, |basis row column| ≤ (2 : Int) ^ height) :
    let report := checkWithWork basis independent steps
    let budget := m * (m - 1 + 200 * LllInputHeight62.bitBudget m n height)
    report.emittedSteps ≤ budget ∧ report.inspections ≤ budget + 1 ∧
      report.replayedSteps ≤ budget ∧
      report.emittedSteps + report.inspections + report.replayedSteps ≤ 3 * budget + 1 := by
  dsimp only
  let report := checkWithWork basis independent steps
  let budget := m * (m - 1 + 200 * LllInputHeight62.bitBudget m n height)
  obtain ⟨emitted, inspected, replayed⟩ := work_bounded_by_source_steps basis independent steps
  have outputBound : (sourceSteps basis independent).length ≤ budget := by
    have instructionBound : (sourceSteps basis independent).length ≤ m * (reduceIndependent basis independent).iterations := by
      simpa only [sourceSteps, List.length_map] using LllComputedTrace62.source_instruction_bound basis independent
    exact instructionBound.trans
      (Nat.mul_le_mul_left m (LllInputHeight62.reduction_polynomial_iteration_bound basis independent height entries))
  have emitBound : report.emittedSteps ≤ budget := emitted.le.trans outputBound
  have inspectBound : report.inspections ≤ budget + 1 := inspected.trans (Nat.add_le_add_right outputBound 1)
  have replayBound : report.replayedSteps ≤ budget := replayed.trans outputBound
  change report.emittedSteps ≤ budget ∧ report.inspections ≤ budget + 1 ∧
    report.replayedSteps ≤ budget ∧
      report.emittedSteps + report.inspections + report.replayedSteps ≤ 3 * budget + 1
  exact ⟨emitBound, inspectBound, replayBound, by omega⟩

end Cryptopals.LllCompactTraceWork62
