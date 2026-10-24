import EdfLinearScan63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The deterministic eight-seed EDF prefix with both actual gcd guards.
Counts include the preliminary gcd and the conditional cubic gcd/power. -/
namespace Cryptopals.EdfFastPrefix63

open GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordTrace GF128WordEDF
open EdfCubicIdentity63 EdfProperGcd63

abbrev Word := GF128Bit.Word

structure Result where
  selected : Option (List Word)
  gcds : Nat
  powers : Nat

def attempt (state : EDFBucket) (counter : Nat) : Result :=
  let seed := mixedSeed counter
  if Proper state seed then ⟨some seed, 1, 0⟩
  else if candidate state seed = [1] then
    let powered := cubicSeed state.value seed state.nonempty state.degree
    if Proper state powered then ⟨some powered, 2, 1⟩ else ⟨none, 2, 1⟩
  else ⟨none, 1, 0⟩

theorem attempt_preliminary (state : EDFBucket) (counter : Nat)
    (proper : Proper state (mixedSeed counter)) :
    attempt state counter = ⟨some (mixedSeed counter), 1, 0⟩ := by
  simp only [attempt, proper, ite_true]

theorem attempt_cubic (state : EDFBucket) (counter : Nat)
    (notProper : ¬Proper state (mixedSeed counter))
    (unitGcd : monicGcdWords (mixedSeed counter) state.value = [1]) :
    attempt state counter =
      if Proper state (cubicSeed state.value (mixedSeed counter) state.nonempty state.degree)
      then ⟨some (cubicSeed state.value (mixedSeed counter) state.nonempty state.degree), 2, 1⟩
      else ⟨none, 2, 1⟩ := by
  simp only [attempt, notProper, ite_false, candidate_seed_first, unitGcd, ite_true]

theorem attempt_skips_nonunit (state : EDFBucket) (counter : Nat)
    (notProper : ¬Proper state (mixedSeed counter))
    (notUnit : monicGcdWords (mixedSeed counter) state.value ≠ [1]) :
    attempt state counter = ⟨none, 1, 0⟩ := by
  simp only [attempt, notProper, ite_false, candidate_seed_first, notUnit]

theorem attempt_sound (state : EDFBucket) (counter : Nat) (seed : List Word)
    (found : (attempt state counter).selected = some seed) : Proper state seed := by
  dsimp only [attempt] at found
  split at found
  · rename_i proper
    cases found
    exact proper
  · split at found
    · split at found
      · rename_i proper
        cases found
        exact proper
      · cases found
    · cases found

theorem attempt_work (state : EDFBucket) (counter : Nat) :
    (attempt state counter).gcds ≤ 2 ∧ (attempt state counter).powers ≤ 1 := by
  dsimp only [attempt]
  split
  · simp
  · split
    · split <;> simp
    · simp

def scan (state : EDFBucket) : List Nat → Result
  | [] => ⟨none, 0, 0⟩
  | counter :: rest =>
      let first := attempt state counter
      match first.selected with
      | some _ => first
      | none =>
          let tail := scan state rest
          ⟨tail.selected, first.gcds + tail.gcds, first.powers + tail.powers⟩

theorem scan_sound (state : EDFBucket) (remaining : List Nat) (seed : List Word)
    (found : (scan state remaining).selected = some seed) : Proper state seed := by
  induction remaining with
  | nil => cases found
  | cons counter rest ih =>
    simp only [scan] at found
    split at found
    · exact attempt_sound state counter seed found
    · exact ih found

theorem scan_work (state : EDFBucket) (remaining : List Nat) :
    (scan state remaining).gcds ≤ 2 * remaining.length ∧
      (scan state remaining).powers ≤ remaining.length := by
  induction remaining with
  | nil => simp only [scan, List.length_nil, Nat.mul_zero, le_refl, and_self]
  | cons counter rest ih =>
    have first := attempt_work state counter
    simp only [scan, List.length_cons]
    split
    · exact ⟨by omega, by omega⟩
    · exact ⟨by dsimp; omega, by dsimp; omega⟩

def runPrefix (state : EDFBucket) : Result := scan state mixedCounters

theorem prefix_sound (state : EDFBucket) (seed : List Word)
    (found : (runPrefix state).selected = some seed) : Proper state seed :=
  scan_sound state mixedCounters seed found

theorem prefix_work (state : EDFBucket) : (runPrefix state).gcds ≤ 16 ∧ (runPrefix state).powers ≤ 8 := by
  simpa only [runPrefix, mixed_counters_length] using scan_work state mixedCounters

theorem prefix_power_iterations (state : EDFBucket) :
    (runPrefix state).powers * PolynomialWordPower63.iterations (componentExponent state.degree) ≤ 1024 * state.degree := by
  have count := (prefix_work state).2
  exact (Nat.mul_le_mul_right _ count).trans (eight_seed_iterations_bound state.degree)

theorem prefix_power_multiplications (state : EDFBucket) :
    (runPrefix state).powers * PolynomialWordPower63.multiplications (componentExponent state.degree) ≤ 2048 * state.degree := by
  have count := (prefix_work state).2
  exact (Nat.mul_le_mul_right _ count).trans (eight_seed_multiplications_bound state.degree)

end Cryptopals.EdfFastPrefix63
