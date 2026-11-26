import PolynomialWordCanonical
import GF128WordSquareFree

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Yun extraction with the actual word-level unit guard and omitted unit
layers. Every state invariant is initialized and preserved by manual gcd
and exact long division; no output layers or successful divisions are given. -/
namespace Cryptopals.YunSource63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordSquareFree
open PolynomialWordCanonical

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField
abbrev Entry := List Word × Nat

structure State where
  algebra : YunState
  remainingCanonical : trimWords algebra.remaining = algebra.remaining
  repeatedCanonical : trimWords algebra.repeated = algebra.repeated
  remainingMonic : (denote algebra.remaining).Monic
  repeatedMonic : (denote algebra.repeated).Monic
  remainingSquarefree : Squarefree (denote algebra.remaining)
  derivativeInvariant : denote algebra.repeated ∣ denote algebra.remaining * derivative (denote algebra.repeated)
  multiplicityPositive : 0 < algebra.multiplicity

theorem stop_iff_length (state : State) : state.algebra.remaining = [1] ↔
    (trimWords state.algebra.remaining).length ≤ 1 := by
  have length := canonical_length_eq_degree_add_one state.algebra.remaining state.algebra.remainingNonempty
  simp only [denote_trimWords] at length
  have unit := (canonical_one_iff state.algebra.remaining state.remainingCanonical).trans
    state.remainingMonic.natDegree_eq_zero.symm
  rw [unit, length]
  omega

def step (state : State) : State where
  algebra := yunStep state.algebra
  remainingCanonical := monicGcdWords_canonical _ _
  repeatedCanonical := (divideWords_canonical state.algebra.repeated
    (sharedWords state.algebra.remaining state.algebra.repeated)
    (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)).1
  remainingMonic := (yunStep_monic state.algebra state.remainingMonic state.repeatedMonic).1
  repeatedMonic := (yunStep_monic state.algebra state.remainingMonic state.repeatedMonic).2
  remainingSquarefree := yunStep_remaining_squarefree state.algebra state.remainingSquarefree
  derivativeInvariant := yunStep_derivative_dvd state.algebra state.derivativeInvariant
  multiplicityPositive := by simpa only [yunStep] using Nat.zero_lt_succ state.algebra.multiplicity

theorem step_algebra (state : State) : (step state).algebra = yunStep state.algebra := rfl

theorem step_remaining (state : State) : (step state).algebra.remaining =
    monicGcdWords state.algebra.remaining state.algebra.repeated := rfl

theorem step_repeated (state : State) : (step state).algebra.repeated =
    (divideWords state.algebra.repeated (sharedWords state.algebra.remaining state.algebra.repeated)
      (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)).1 := rfl

theorem step_multiplicity (state : State) : (step state).algebra.multiplicity = state.algebra.multiplicity + 1 := rfl

theorem layer_canonical (state : State) : trimWords (yunLayer state.algebra) = yunLayer state.algebra :=
  (divideWords_canonical state.algebra.remaining (sharedWords state.algebra.remaining state.algebra.repeated)
    (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)).1

theorem layer_exact (state : State) :
    (divideWords state.algebra.remaining (sharedWords state.algebra.remaining state.algebra.repeated)
      (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)).2 = [] ∧
    denote (step state).algebra.remaining * denote (yunLayer state.algebra) = denote state.algebra.remaining :=
  divideWords_exact_of_dvd _ _ _ (monicGcdWords_universal _ _).1

theorem repeated_exact (state : State) :
    (divideWords state.algebra.repeated (sharedWords state.algebra.remaining state.algebra.repeated)
      (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)).2 = [] ∧
    denote (step state).algebra.remaining * denote (step state).algebra.repeated = denote state.algebra.repeated :=
  divideWords_exact_of_dvd _ _ _ (monicGcdWords_universal _ _).2.1

def measure (state : State) : Nat := yunMeasure state.algebra

theorem measure_at_least_two (state : State) : 2 ≤ measure state := by
  have left := List.length_pos_iff.mpr state.algebra.remainingNonempty
  have right := List.length_pos_iff.mpr state.algebra.repeatedNonempty
  unfold measure yunMeasure
  omega

theorem step_measure_strict (state : State) (active : state.algebra.remaining ≠ [1]) : measure (step state) < measure state := by
  apply yunStep_measure_strict
  exact (monic_nonunit_iff_degree _ state.remainingCanonical state.remainingMonic).mp active

def emitted (state : State) : List Entry :=
  let layer := yunLayer state.algebra
  if layer = [1] then [] else [(layer, state.algebra.multiplicity)]

structure Result where
  entries : List Entry
  finalState : State
  rounds : Nat

def loop (state : State) : Result :=
  if state.algebra.remaining = [1] then ⟨[], state, 0⟩
  else
    let tail := loop (step state)
    ⟨emitted state ++ tail.entries, tail.finalState, tail.rounds + 1⟩
  termination_by measure state
  decreasing_by exact step_measure_strict state (by assumption)

theorem loop_eq (state : State) : (loop state).entries = (yunLoop state.algebra).1 ∧
    (loop state).finalState.algebra = (yunLoop state.algebra).2 := by
  rw [loop]
  split
  · rename_i unit
    have stop := (stop_iff_length state).mp unit
    rw [yunLoop]
    simp only [stop, dite_true]
    constructor <;> trivial
  · rename_i active
    have notStop : ¬(trimWords state.algebra.remaining).length ≤ 1 :=
      fun stop => active ((stop_iff_length state).mpr stop)
    have next := loop_eq (step state)
    rw [step_algebra] at next
    rw [yunLoop]
    simp only [notStop, dite_false]
    by_cases unit : yunLayer state.algebra = [1]
    · simpa only [emitted, unit, ite_true, dite_true, List.nil_append] using next
    · simpa only [emitted, unit, ite_false, dite_false, List.singleton_append] using
        And.intro (congrArg (List.cons (yunLayer state.algebra, state.algebra.multiplicity)) next.1) next.2
  termination_by measure state
  decreasing_by all_goals apply step_measure_strict; assumption

theorem loop_terminal_unit (state : State) : (loop state).finalState.algebra.remaining = [1] := by
  rw [(loop_eq state).2]
  have canonical := yunLoop_terminal_remaining_canonical state.algebra state.remainingCanonical
  exact canonical.symm.trans (yunLoop_terminal_unit_words state.algebra state.remainingMonic state.repeatedMonic)

theorem loop_measure_bound (state : State) : (loop state).rounds + measure (loop state).finalState ≤ measure state := by
  rw [loop]
  split
  · simp only [zero_add, le_refl]
  · rename_i active
    have next := loop_measure_bound (step state)
    have smaller := step_measure_strict state active
    dsimp only []
    omega
  termination_by measure state
  decreasing_by all_goals apply step_measure_strict; assumption

theorem loop_multiplicity (state : State) :
    (loop state).finalState.algebra.multiplicity = state.algebra.multiplicity + (loop state).rounds := by
  rw [loop]
  split
  · simp only [add_zero]
  · have next := loop_multiplicity (step state)
    rw [step_multiplicity] at next
    dsimp only []
    omega
  termination_by measure state
  decreasing_by apply step_measure_strict; assumption

theorem loop_entry_lower (state : State) : ∀ entry ∈ (loop state).entries, state.algebra.multiplicity ≤ entry.2 := by
  rw [loop]
  split
  · simp only [List.not_mem_nil, false_implies, implies_true]
  · intro entry member
    rcases List.mem_append.mp member with first | later
    · dsimp only [emitted] at first
      split at first
      · cases first
      · have same := List.mem_singleton.mp first
        subst entry
        exact le_refl _
    · have lower := loop_entry_lower (step state) entry later
      rw [step_multiplicity] at lower
      omega
  termination_by measure state
  decreasing_by apply step_measure_strict; assumption

theorem loop_increasing (state : State) : (loop state).entries.Pairwise (fun left right => left.2 < right.2) := by
  rw [loop]
  split
  · exact List.Pairwise.nil
  · have next := loop_increasing (step state)
    dsimp only []
    dsimp only [emitted]
    split
    · exact next
    · apply List.pairwise_cons.mpr
      refine ⟨?_, next⟩
      intro entry member
      have lower := loop_entry_lower (step state) entry member
      rw [step_multiplicity] at lower
      omega
  termination_by measure state
  decreasing_by apply step_measure_strict; assumption

def initial (value : List Word) (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) : State where
  algebra := yunInitial value nonempty
  remainingCanonical := (divideWords_canonical value (repeatedPartWords value) (repeatedPart_trim_nonempty value nonempty)).1
  repeatedCanonical := monicGcdWords_canonical value (derivativeWords value)
  remainingMonic := (yunInitial_monic value nonempty monic).1
  repeatedMonic := (yunInitial_monic value nonempty monic).2
  remainingSquarefree := remainingWords_squarefree value nonempty
  derivativeInvariant := initial_repeated_derivative_dvd value nonempty
  multiplicityPositive := show 0 < 1 from by decide

theorem initial_exact (value : List Word) (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    (divideWords value (repeatedPartWords value) (repeatedPart_trim_nonempty value nonempty)).2 = [] ∧
      denote (initial value nonempty monic).algebra.repeated * denote (initial value nonempty monic).algebra.remaining = denote value :=
  divideWords_exact_of_dvd value _ _ (repeatedPart_divides_value value)

theorem initial_measure (value : List Word) (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    measure (initial value nonempty monic) = (denote value).natDegree + 2 := by
  let state := initial value nonempty monic
  have left := canonical_length_eq_degree_add_one state.algebra.remaining state.algebra.remainingNonempty
  have right := canonical_length_eq_degree_add_one state.algebra.repeated state.algebra.repeatedNonempty
  simp only [denote_trimWords] at left right
  have degrees : (denote value).natDegree = (denote state.algebra.repeated).natDegree + (denote state.algebra.remaining).natDegree := by
    rw [← (initial_exact value nonempty monic).2]
    exact Polynomial.natDegree_mul state.repeatedMonic.ne_zero state.remainingMonic.ne_zero
  change (trimWords state.algebra.remaining).length + (trimWords state.algebra.repeated).length = _
  omega

theorem initial_round_bound (value : List Word) (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    (loop (initial value nonempty monic)).rounds ≤ (denote value).natDegree := by
  have bound := loop_measure_bound (initial value nonempty monic)
  have terminal := measure_at_least_two (loop (initial value nonempty monic)).finalState
  rw [initial_measure] at bound
  omega

theorem terminal_derivative_empty (state : State) : derivativeWords (loop state).finalState.algebra.repeated = [] := by
  let terminal := (loop state).finalState
  have invariant := terminal.derivativeInvariant
  rw [loop_terminal_unit state, denote_one, one_mul] at invariant
  have zero := Polynomial.eq_zero_of_dvd_of_degree_lt invariant (Polynomial.degree_derivative_lt terminal.repeatedMonic.ne_zero)
  have encoded : denote (derivativeWords terminal.algebra.repeated) = 0 := by rw [denote_derivativeWords, zero]
  have canonical : trimWords (derivativeWords terminal.algebra.repeated) = derivativeWords terminal.algebra.repeated := trimWords_idempotent _
  exact canonical.symm.trans ((denote_zero_iff _).mp encoded)

theorem terminal_odd_zero (state : State) : oddCoefficientsZero (loop state).finalState.algebra.repeated :=
  (derivativeWords_empty_iff_oddCoefficientsZero _).mp (terminal_derivative_empty state)

theorem initial_reconstruction (value : List Word) (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    yunProduct (loop (initial value nonempty monic)).entries *
      denote (loop (initial value nonempty monic)).finalState.algebra.repeated = denote value := by
  rw [(loop_eq _).1, (loop_eq _).2]
  exact (yunInitial_monic_reconstruction value nonempty monic).symm

end Cryptopals.YunSource63
