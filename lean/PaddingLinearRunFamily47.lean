import PaddingSingletonRefine47

set_option autoImplicit false

namespace Cryptopals.PaddingLinearRunFamily47

open PaddingIntervals PaddingOracleSourceTrace PaddingSourceController
open PaddingSourceScan PaddingLinearPlateauFamily47
open PaddingLinearSelectorFamily47 PaddingSingletonRefine47

theorem scan_next_hit_with_fuel (b j : Int) (fuel : Nat)
    (positiveB : 0 < b) (nonnegativeJ : 0 ≤ j)
    (beforeEdge : 3 + 384 * (j + 1) < b) (enough : 128 ≤ fuel) :
    (scan (honestOracle b) (2 + 128 * j)
      (2 + 128 * j + (fuel : Int) - 1) fuel).answer =
        some (1 + 128 * (j + 1)) ∧
    (scan (honestOracle b) (2 + 128 * j)
      (2 + 128 * j + (fuel : Int) - 1) fuel).calls = 128 := by
  let first := 2 + 128 * j
  let hit := 1 + 128 * (j + 1)
  let last := first + (fuel : Int) - 1
  have hitWithin : first ≤ hit ∧ hit ≤ last := by
    dsimp [first, hit, last]
    omega
  have accepted : honestOracle b hit = true := by
    simpa [honestOracle, PrefixAccepted, Bool.and_eq_true] using
      (separated_candidates_share_hits b (j + 1)
        positiveB (by omega) beforeEdge).1
  have rejected : ∀ multiplier, first ≤ multiplier → multiplier < hit →
      honestOracle b multiplier = false := by
    intro multiplier low high
    exact rejects_between b j multiplier positiveB nonnegativeJ
      (by dsimp [first] at low; omega) (by dsimp [hit] at high; omega)
      (by dsimp [hit] at high; omega)
  cases answer : (scan (honestOracle b) first last fuel).answer with
  | none =>
      have detail := absent_properties (honestOracle b) first last fuel answer
      have count : (scan (honestOracle b) first last fuel).calls = fuel := by
        have length : (last - first + 1).toNat = fuel := by
          dsimp [last]
          omega
        rw [detail.1, length]
        simp
      have denied := detail.2 hit hitWithin.1 (by rw [count]; dsimp [last] at hitWithin; omega)
      rw [accepted] at denied
      contradiction
  | some value =>
      have detail := found_properties (honestOracle b) first last value fuel answer
      have same : value = hit := by
        by_contra different
        rcases lt_or_gt_of_ne different with less | greater
        · have falseAt := rejected value detail.1 less
          have trueAt := detail.2.2.1
          rw [falseAt] at trueAt
          cases trueAt
        · have falseAt := detail.2.2.2.2 hit hitWithin.1 greater
          rw [accepted] at falseAt
          contradiction
      subst value
      constructor
      · simp only [hit]
      · have count := detail.2.2.2.1
        have span : (hit - first + 1).toNat = 128 := by
          dsimp [hit, first]
          omega
        exact count.trans span

theorem selector_next_hit_with_fuel (b j : Int) (fuel : Nat)
    (positiveB : 0 < b) (nonnegativeJ : 0 ≤ j)
    (beforeEdge : 3 + 384 * (j + 1) < b) (enough : 128 ≤ fuel) :
    (choose (honestOracle b) (256 * b) b
      (pairState b (1 + 128 * j)) fuel).answer =
        some (1 + 128 * (j + 1)) ∧
    (choose (honestOracle b) (256 * b) b
      (pairState b (1 + 128 * j)) fuel).calls = 128 := by
  have firstEq : 1 + 128 * j + 1 = 2 + 128 * j := by omega
  simpa [choose, pairState, linear, firstEq] using
    scan_next_hit_with_fuel b j fuel positiveB nonnegativeJ beforeEdge enough

def pairIntervals (b : Int) : List Interval :=
  [(2 * b + 1, 2 * b + 1), (2 * b + 3, 2 * b + 3)]

/-- Exact recursive execution on the explicit separated two-point state.
    The statement counts actual oracle calls, not just selected hits. -/
theorem run_pair_calls (b j : Int) (steps : Nat) (state : State)
    (positiveB : 0 < b) (nonnegativeJ : 0 ≤ j)
    (beforeEdge : 3 + 384 * (j + (steps : Int)) < b)
    (shape : state.intervals = pairIntervals b)
    (previous : state.previous = some (1 + 128 * j)) :
    (run (honestOracle b) (256 * b) b state (128 * steps)).state.intervals =
      pairIntervals b ∧
    (run (honestOracle b) (256 * b) b state (128 * steps)).state.previous =
      some (1 + 128 * (j + (steps : Int))) ∧
    (run (honestOracle b) (256 * b) b state (128 * steps)).calls =
      128 * steps ∧
    (run (honestOracle b) (256 * b) b state (128 * steps)).answer = none := by
  induction steps generalizing j state with
  | zero =>
      have read : readout state.intervals = none := by rw [shape]; rfl
      rw [run.eq_def, read]
      simp [shape, previous]
  | succ remaining ih =>
      let fuel := (128 * remaining + 127) + 1
      have fuelEq : 128 * (remaining + 1) = fuel := by
        dsimp [fuel]
        omega
      let hit := 1 + 128 * (j + 1)
      let selection := choose (honestOracle b) (256 * b) b state fuel
      have read : readout state.intervals = none := by rw [shape]; rfl
      have firstEdge : 3 + 384 * (j + 1) < b := by
        omega
      have choiceEq : selection =
          choose (honestOracle b) (256 * b) b
            (pairState b (1 + 128 * j)) fuel := by
        dsimp [selection, choose, pairState]
        rw [previous, shape]
        rfl
      have picked := selector_next_hit_with_fuel b j fuel positiveB
        nonnegativeJ firstEdge (by dsimp [fuel]; omega)
      have observed : selection.answer = some hit := by
        rw [choiceEq]
        exact picked.1
      have callCount : selection.calls = 128 := by
        rw [choiceEq]
        exact picked.2
      let next := nextState state (selectedStep (256 * b) b state selection hit)
      have nextShape : next.intervals = pairIntervals b := by
        dsimp [next, nextState, selectedStep]
        rw [shape]
        exact refine_separated_pair b (j + 1) positiveB (by omega) firstEdge
      have nextPrevious : next.previous = some (1 + 128 * (j + 1)) := rfl
      have remainingFuel : fuel - selection.calls = 128 * remaining := by
        rw [callCount]
        dsimp [fuel]
        omega
      have later := ih (j + 1) next (by omega) (by omega)
        nextShape nextPrevious
      rw [fuelEq, run.eq_def, read]
      rw [show fuel = (128 * remaining + 127) + 1 from rfl]
      dsimp only
      rw [observed]
      dsimp only
      rw [dite_eq_left (by dsimp [hit]; omega),
        dite_eq_left (by rw [callCount]; omega)]
      change
        (run (honestOracle b) (256 * b) b next (fuel - selection.calls)).state.intervals =
          pairIntervals b ∧
        (run (honestOracle b) (256 * b) b next (fuel - selection.calls)).state.previous =
          some (1 + 128 * (j + (remaining + 1 : Nat))) ∧
        selection.calls +
          (run (honestOracle b) (256 * b) b next (fuel - selection.calls)).calls =
            128 * (remaining + 1) ∧
        (run (honestOracle b) (256 * b) b next (fuel - selection.calls)).answer = none
      rw [remainingFuel]
      refine ⟨later.1, ?_, ?_, later.2.2.2⟩
      · convert later.2.1 using 1
        congr 1
        omega
      · rw [callCount, later.2.2.1]
        omega

theorem pair_state_domain (b j : Int) (width : 3 < b) (nonnegativeJ : 0 ≤ j) :
    StateDomain b (pairState b (1 + 128 * j)) := by
  constructor
  · intro interval member
    simp only [pairState, List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with same | same
    · subst interval
      dsimp
      omega
    · subst interval
      dsimp
      omega
  · intro previous same
    simp only [pairState, Option.some.injEq] at same
    omega

/-- A symbolic 128-million-call execution certificate, with no large
    `decide` computation. The modulus here is an abstract byte-ratio witness,
    not a two-prime RSA modulus and not an initial reachable state. -/
theorem million_step_fixture :
    let b : Int := 256 ^ 4
    let state := pairState b 1
    StateDomain b state ∧
      (run (honestOracle b) (256 * b) b state 128000000).state.intervals =
        pairIntervals b ∧
      (run (honestOracle b) (256 * b) b state 128000000).calls = 128000000 ∧
      (run (honestOracle b) (256 * b) b state 128000000).answer = none := by
  have domain := pair_state_domain (256 ^ 4) 0 (by norm_num) (by norm_num)
  have result := run_pair_calls (256 ^ 4) 0 1000000 (pairState (256 ^ 4) 1)
    (by norm_num) (by norm_num) (by norm_num) (by rfl) (by rfl)
  exact ⟨domain, result.1, result.2.2.1, result.2.2.2⟩

end Cryptopals.PaddingLinearRunFamily47
