import PaddingSymbolicBoundary47
import Mathlib.Data.Nat.Log

set_option autoImplicit false

namespace Cryptopals.PaddingSymbolicTrace47

open PaddingOracleSourceTrace PaddingSourceController
open PaddingLinearSelectorFamily47 PaddingSymbolicNextGeometry47
open PaddingSymbolicNextState47
open PaddingSymbolicBoundary47
open PaddingSecondHit47

def indexAt : Nat → Int
  | 0 => 1
  | k + 1 => nextIndex (indexAt k)

theorem index_at_positive (k : Nat) : 1 ≤ indexAt k := by
  induction k with
  | zero => simp [indexAt]
  | succ k ih =>
      change 1 ≤ nextIndex (indexAt k)
      dsimp [nextIndex]
      omega

theorem index_at_closed (k : Nat) :
    indexAt k = (2 : Int) ^ (k + 1) - 1 := by
  induction k with
  | zero => norm_num [indexAt]
  | succ k ih =>
      change nextIndex (indexAt k) = (2 : Int) ^ ((k + 1) + 1) - 1
      rw [ih, pow_succ]
      dsimp [nextIndex]
      ring

theorem multiplier_at_closed (k : Nat) :
    currentMultiplier (indexAt k) =
      128 * (2 : Int) ^ (k + 1) - 127 := by
  rw [index_at_closed]
  dsimp [currentMultiplier]
  ring

theorem next_multiplier_at_closed (k : Nat) :
    nextMultiplier (indexAt k) =
      128 * (2 : Int) ^ ((k + 1) + 1) - 127 := by
  change currentMultiplier (indexAt (k + 1)) = _
  exact multiplier_at_closed (k + 1)

theorem index_at_monotone (i k : Nat) (before : i ≤ k) :
    indexAt i ≤ indexAt k := by
  induction k generalizing i with
  | zero =>
      have atZero : i = 0 := by omega
      subst i
      exact le_refl _
  | succ k ih =>
      by_cases last : i = k + 1
      · subst i
        exact le_refl _
      · have early : i ≤ k := by omega
        have prior := ih i early
        change indexAt i ≤ nextIndex (indexAt k)
        have positive := index_at_positive k
        dsimp [nextIndex]
        omega

theorem index_at_linear_lower (k : Nat) :
    (k : Int) + 1 ≤ indexAt k := by
  induction k with
  | zero => norm_num [indexAt]
  | succ k ih =>
      change (↑(k + 1) : Int) + 1 ≤ nextIndex (indexAt k)
      dsimp [nextIndex]
      omega

/-- The first crossing of `b` exists; the preceding symbolic multiplier
    still lies below `b`. -/
theorem exists_first_boundary (b : Int) (largeB : 129 < b) :
    ∃ k : Nat, k ≤ Nat.log 2 b.toNat ∧
      currentMultiplier (indexAt k) < b ∧
      b ≤ nextMultiplier (indexAt k) := by
  have nonnegativeB : 0 ≤ b := by omega
  let bound := Nat.log 2 b.toNat
  have powBoundNat : b.toNat < (2 : Nat) ^ (bound + 1) :=
    Nat.lt_pow_succ_log_self (by omega) b.toNat
  have same : (b.toNat : Int) = b := Int.toNat_of_nonneg nonnegativeB
  have powBound : b < (2 : Int) ^ (bound + 1) := by
    rw [← same]
    exact_mod_cast powBoundNat
  have indexLarge : b ≤ indexAt bound := by
    rw [index_at_closed]
    omega
  have witness : b ≤ nextMultiplier (indexAt bound) := by
    dsimp [nextMultiplier, nextIndex, currentMultiplier]
    omega
  have eventually : ∃ k : Nat, b ≤ nextMultiplier (indexAt k) := by
    exact ⟨bound, witness⟩
  let k := Nat.find eventually
  have crossing : b ≤ nextMultiplier (indexAt k) := Nat.find_spec eventually
  have kBound : k ≤ bound := by
    by_contra later
    have notYet : ¬ b ≤ nextMultiplier (indexAt bound) :=
      Nat.find_min eventually (by omega)
    exact notYet witness
  by_cases zero : k = 0
  · refine ⟨k, kBound, ?_, crossing⟩
    rw [zero]
    norm_num [indexAt, currentMultiplier] at *
    omega
  · have priorIndex : k - 1 < k := by omega
    have beforeCrossing : ¬ b ≤ nextMultiplier (indexAt (k - 1)) :=
      Nat.find_min eventually priorIndex
    have priorEq : nextMultiplier (indexAt (k - 1)) =
        currentMultiplier (indexAt k) := by
      have successor : k - 1 + 1 = k := by omega
      rw [← successor]
      rfl
    rw [priorEq] at beforeCrossing
    exact ⟨k, kBound, by omega, crossing⟩

theorem guarded_of_current_small (b : Int) (k : Nat)
    (currentSmall : currentMultiplier (indexAt k) < b) :
    ∀ i < k, nextMultiplier (indexAt i) < b := by
  intro i before
  have monotone := index_at_monotone (i + 1) k (by omega)
  change currentMultiplier (indexAt (i + 1)) < b
  dsimp [currentMultiplier] at currentSmall ⊢
  omega

structure Cursor where
  state : State
  fuel : Nat
  index : Int
  used : Nat

def initialCursor (state : State) (fuel : Nat) : Cursor :=
  ⟨state, fuel, 1, 0⟩

def advanceCursor (b : Int) (cursor : Cursor) : Cursor :=
  let calls := (choose (honestOracle b) (256 * b) b
    cursor.state cursor.fuel).calls
  ⟨advance b cursor.index cursor.state cursor.fuel,
    cursor.fuel - calls, nextIndex cursor.index, cursor.used + calls⟩

def cursorAt (b : Int) (state : State) (fuel : Nat) : Nat → Cursor
  | 0 => initialCursor state fuel
  | k + 1 => advanceCursor b (cursorAt b state fuel k)

/-- Every guarded prefix consists of actual `choose` and `selectedStep`
    transitions. Its consumed oracle calls are at most two per step. -/
theorem cursor_at_invariant (b : Int) (initial : State)
    (initialPrevious : initial.previous = some (currentMultiplier 1))
    (initialIntervals : initial.intervals =
      [(2 * b, 2 * b + currentWidth b 1)]) :
    ∀ (k fuel : Nat), 2 * k ≤ fuel →
      (∀ i < k, nextMultiplier (indexAt i) < b) →
      (cursorAt b initial fuel k).index = indexAt k ∧
      (cursorAt b initial fuel k).state.previous =
        some (currentMultiplier (indexAt k)) ∧
      (cursorAt b initial fuel k).state.intervals =
        [(2 * b, 2 * b + currentWidth b (indexAt k))] ∧
      (cursorAt b initial fuel k).used ≤ 2 * k ∧
      (cursorAt b initial fuel k).fuel +
        (cursorAt b initial fuel k).used = fuel := by
  intro k
  induction k with
  | zero =>
      intro fuel _ _
      simp [cursorAt, initialCursor, indexAt, initialPrevious,
        initialIntervals]
  | succ k ih =>
      intro fuel enough guarded
      have early : ∀ i < k, nextMultiplier (indexAt i) < b := by
        intro i below
        exact guarded i (by omega)
      have old := ih fuel (by omega) early
      let cursor := cursorAt b initial fuel k
      have indexEq : cursor.index = indexAt k := old.1
      have previous : cursor.state.previous =
          some (currentMultiplier cursor.index) := by
        rw [indexEq]
        exact old.2.1
      have intervals : cursor.state.intervals =
          [(2 * b, 2 * b + currentWidth b cursor.index)] := by
        rw [indexEq]
        exact old.2.2.1
      have positiveJ : 1 ≤ cursor.index := by
        rw [indexEq]
        exact index_at_positive k
      have nextSmall : nextMultiplier cursor.index < b := by
        rw [indexEq]
        exact guarded k (by omega)
      let calls := (choose (honestOracle b) (256 * b) b
        cursor.state cursor.fuel).calls
      have enoughNow : 2 ≤ cursor.fuel := by
        have usedBound : cursor.used ≤ 2 * k := old.2.2.2.1
        have conserved : cursor.fuel + cursor.used = fuel := old.2.2.2.2
        omega
      have transition := symbolic_advance b cursor.index cursor.state
        cursor.fuel positiveJ nextSmall enoughNow previous intervals
      have callsAtMost : calls ≤ 2 := transition.2.2.2.2
      have callsWithinFuel : calls ≤ cursor.fuel := by omega
      have nextUsed : cursor.used + calls ≤ 2 * (k + 1) := by
        have usedBound : cursor.used ≤ 2 * k := old.2.2.2.1
        omega
      have nextConserved : cursor.fuel - calls +
          (cursor.used + calls) = fuel := by
        have conserved : cursor.fuel + cursor.used = fuel := old.2.2.2.2
        omega
      change (advanceCursor b cursor).index = indexAt (k + 1) ∧
        (advanceCursor b cursor).state.previous =
          some (currentMultiplier (indexAt (k + 1))) ∧
        (advanceCursor b cursor).state.intervals =
          [(2 * b, 2 * b + currentWidth b (indexAt (k + 1)))] ∧
        (advanceCursor b cursor).used ≤ 2 * (k + 1) ∧
        (advanceCursor b cursor).fuel +
          (advanceCursor b cursor).used = fuel
      refine ⟨?_, ?_, ?_, ?_, ?_⟩
      · simp only [advanceCursor, indexAt, indexEq]
      · simpa only [advanceCursor, indexAt, indexEq, nextMultiplier] using
          transition.1
      · simpa only [advanceCursor, indexAt, indexEq] using
          transition.2.1
      · exact nextUsed
      · exact nextConserved

/-- The symbolic trace reaches an exact interval whose at-most-three
    candidates are resolved by the two proved boundary probes. -/
theorem reached_terminal_decoder (b : Int) (initial : State)
    (fuel k : Nat) (residue : Int)
    (initialPrevious : initial.previous = some (currentMultiplier 1))
    (initialIntervals : initial.intervals =
      [(2 * b, 2 * b + currentWidth b 1)])
    (enough : 2 * k ≤ fuel)
    (guarded : ∀ i < k, nextMultiplier (indexAt i) < b)
    (currentSmall : currentMultiplier (indexAt k) < b)
    (atBoundary : b ≤ nextMultiplier (indexAt k))
    (nonnegativeResidue : 0 ≤ residue)
    (inside : residue ≤ currentWidth b (indexAt k)) :
    (cursorAt b initial fuel k).state.intervals =
      [(2 * b, 2 * b + currentWidth b (indexAt k))] ∧
    (cursorAt b initial fuel k).used ≤ 2 * k ∧
    terminalReadout b
      (candidateOracle b residue (nextMultiplier (indexAt k)))
      (candidateOracle b residue (midpointProbe b)) =
        2 * b + residue := by
  have trace := cursor_at_invariant b initial initialPrevious
    initialIntervals k fuel enough guarded
  exact ⟨trace.2.2.1, trace.2.2.2.1,
    terminal_two_probe_recovery b (indexAt k) residue
      (index_at_positive k) currentSmall atBoundary
      nonnegativeResidue inside⟩

theorem reached_terminal_decoder_from_boundary (b : Int)
    (initial : State) (fuel k : Nat) (residue : Int)
    (initialPrevious : initial.previous = some (currentMultiplier 1))
    (initialIntervals : initial.intervals =
      [(2 * b, 2 * b + currentWidth b 1)])
    (enough : 2 * k ≤ fuel)
    (currentSmall : currentMultiplier (indexAt k) < b)
    (atBoundary : b ≤ nextMultiplier (indexAt k))
    (nonnegativeResidue : 0 ≤ residue)
    (inside : residue ≤ currentWidth b (indexAt k)) :
    (cursorAt b initial fuel k).state.intervals =
      [(2 * b, 2 * b + currentWidth b (indexAt k))] ∧
    (cursorAt b initial fuel k).used ≤ 2 * k ∧
    terminalReadout b
      (candidateOracle b residue (nextMultiplier (indexAt k)))
      (candidateOracle b residue (midpointProbe b)) =
        2 * b + residue := by
  exact reached_terminal_decoder b initial fuel k residue
    initialPrevious initialIntervals enough
    (guarded_of_current_small b k currentSmall)
    currentSmall atBoundary nonnegativeResidue inside

theorem terminal_trace_exists (b : Int) (initial : State) (fuel : Nat)
    (largeB : 129 < b)
    (initialPrevious : initial.previous = some (currentMultiplier 1))
    (initialIntervals : initial.intervals =
      [(2 * b, 2 * b + currentWidth b 1)])
    (enough : 2 * Nat.log 2 b.toNat ≤ fuel) :
    ∃ k : Nat, k ≤ Nat.log 2 b.toNat ∧
      (cursorAt b initial fuel k).state.intervals =
        [(2 * b, 2 * b + currentWidth b (indexAt k))] ∧
      (cursorAt b initial fuel k).used ≤ 2 * k ∧
      terminalReadout b
        (honestOracle b (nextMultiplier (indexAt k)))
        (honestOracle b (midpointProbe b)) = 2 * b + 1 := by
  obtain ⟨k, kBound, currentSmall, atBoundary⟩ :=
    exists_first_boundary b largeB
  have enoughK : 2 * k ≤ fuel := by omega
  have inside := (boundary_width_one_or_two b (indexAt k)
    (index_at_positive k) currentSmall atBoundary).1
  have reached := reached_terminal_decoder_from_boundary b initial fuel
    k 1 initialPrevious initialIntervals enoughK currentSmall atBoundary
    (by omega) inside
  refine ⟨k, kBound, reached.1, reached.2.1, ?_⟩
  simpa only [candidate_one_is_honest] using reached.2.2

/-- From the standard full interval, the first executable choice reaches
    the anchored trace; the separate two-probe readout resolves its boundary. -/
theorem initial_to_terminal_trace (b : Int) (initial : State)
    (fuel : Nat) (largeB : 387 < b)
    (firstEnough : 46 ≤ fuel)
    (totalEnough : 44 + 2 * Nat.log 2 b.toNat ≤ fuel)
    (initialPrevious : initial.previous = none)
    (initialIntervals : initial.intervals = [(2 * b, 3 * b - 1)]) :
    (choose (honestOracle b) (256 * b) b initial fuel).answer =
      some 129 ∧
    (choose (honestOracle b) (256 * b) b initial fuel).calls = 44 ∧
    ∃ k : Nat, k ≤ Nat.log 2 b.toNat ∧
      (cursorAt b (afterFirstChoice b initial fuel) (fuel - 44) k).state.intervals =
        [(2 * b, 2 * b + currentWidth b (indexAt k))] ∧
      (cursorAt b (afterFirstChoice b initial fuel) (fuel - 44) k).used ≤ 2 * k ∧
      terminalReadout b
        (honestOracle b (nextMultiplier (indexAt k)))
        (honestOracle b (midpointProbe b)) = 2 * b + 1 := by
  have first := first_two_selected_choices b initial fuel largeB firstEnough
    initialPrevious initialIntervals
  have anchoredPrevious : (afterFirstChoice b initial fuel).previous =
      some (currentMultiplier 1) := by
    norm_num [afterFirstChoice, nextState, selectedStep,
      currentMultiplier]
  have anchoredIntervals : (afterFirstChoice b initial fuel).intervals =
      [(2 * b, 2 * b + currentWidth b 1)] := by
    simpa [currentWidth, currentMultiplier, firstWidth] using first.2.2.1
  have remaining : 2 * Nat.log 2 b.toNat ≤ fuel - 44 := by omega
  have terminal := terminal_trace_exists b (afterFirstChoice b initial fuel)
    (fuel - 44) (by omega) anchoredPrevious anchoredIntervals remaining
  exact ⟨first.1, first.2.1, terminal⟩

/-- Call count for the witness route with the separate two-probe terminal
    readout. This is not the unchanged `run` controller's terminal policy. -/
theorem initial_to_terminal_call_budget (b : Int) (initial : State)
    (fuel : Nat) (largeB : 387 < b)
    (firstEnough : 46 ≤ fuel)
    (totalEnough : 44 + 2 * Nat.log 2 b.toNat + 2 ≤ fuel)
    (initialPrevious : initial.previous = none)
    (initialIntervals : initial.intervals = [(2 * b, 3 * b - 1)]) :
    ∃ k : Nat, k ≤ Nat.log 2 b.toNat ∧
      44 +
        (cursorAt b (afterFirstChoice b initial fuel) (fuel - 44) k).used + 2 ≤
          fuel ∧
      44 +
        (cursorAt b (afterFirstChoice b initial fuel) (fuel - 44) k).used + 2 ≤
          44 + 2 * Nat.log 2 b.toNat + 2 ∧
      terminalReadout b
        (honestOracle b (nextMultiplier (indexAt k)))
        (honestOracle b (midpointProbe b)) = 2 * b + 1 := by
  obtain ⟨_, _, k, kBound, _, usedBound, correct⟩ :=
    initial_to_terminal_trace b initial fuel largeB firstEnough (by omega)
      initialPrevious initialIntervals
  refine ⟨k, kBound, ?_, ?_, correct⟩ <;> omega

end Cryptopals.PaddingSymbolicTrace47
