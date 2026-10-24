import DdfCachedState63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The optimized DDF controller: cache Frobenius values, omit unit buckets,
stop below twice the next degree, and emit the remaining irreducible tail.
The actual list-length measure proves termination without a fuel premise. -/
namespace Cryptopals.DdfCachedLoop63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordFrobenius PolynomialWordCanonical DdfCachedState63

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField
abbrev Entry := List Word × Nat

def Running (state : State) : Prop :=
  2 * state.algebra.degree ≤ state.algebra.current.length - 1

instance (state : State) : Decidable (Running state) :=
  inferInstanceAs (Decidable (_ ≤ _))

def measure (state : State) : Nat := state.algebra.current.length - state.algebra.degree

theorem current_length (state : State) :
    state.algebra.current.length = (denote state.algebra.current).natDegree + 1 := by
  simpa only [state.canonical, denote_trimWords] using
    canonical_length_eq_degree_add_one state.algebra.current state.algebra.currentNonempty

theorem running_iff (state : State) : Running state ↔
    2 * state.algebra.degree ≤ (denote state.algebra.current).natDegree := by
  simp only [Running, current_length, Nat.add_sub_cancel]

theorem step_degree (state : State) : (step state).algebra.degree = state.algebra.degree + 1 := rfl

theorem step_degree_le (state : State) :
    (denote (step state).algebra.current).natDegree ≤ (denote state.algebra.current).natDegree :=
  Polynomial.natDegree_le_of_dvd (nextCurrent_divides state) state.algebra.currentMonic.ne_zero

theorem measure_decreases (state : State) (active : Running state) : measure (step state) < measure state := by
  have bound := step_degree_le state
  have continued := (running_iff state).mp active
  have positive := state.algebra.degreePositive
  simp only [measure, current_length, step_degree]
  omega

structure Report where
  entries : List Entry
  finalState : State
  rounds : Nat

def loop (state : State) : Report := by
  if active : Running state then
    let result := loop (step state)
    exact ⟨if layer state = [1] then result.entries else (layer state, state.algebra.degree) :: result.entries,
      result.finalState, result.rounds + 1⟩
  else exact ⟨[], state, 0⟩
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

noncomputable def product : List Entry → Polynomial Field
  | [] => 1
  | entry :: rest => denote entry.1 * product rest

def Classified (entry : Entry) : Prop :=
  (denote entry.1).Monic ∧ Squarefree (denote entry.1) ∧
    trimWords entry.1 = entry.1 ∧ entry.1 ≠ [1] ∧ 0 < entry.2 ∧
    ∀ factor : Polynomial Field, Irreducible factor → factor ∣ denote entry.1 → factor.natDegree = entry.2

theorem layer_classified (state : State) (nonunit : layer state ≠ [1]) :
    Classified (layer state, state.algebra.degree) := by
  refine ⟨?_, ?_, ?_, nonunit, state.algebra.degreePositive, ?_⟩
  · rw [layer_eq]
    exact ddfBucket_monic state.algebra
  · rw [layer_eq]
    exact ddfBucket_squarefree state.algebra
  · exact monicGcdWords_canonical _ _
  · intro factor irreducible divides
    rw [layer_eq] at divides
    exact ddfBucket_irreducible_degree state.algebra factor irreducible divides

theorem loop_stopped (state : State) : ¬Running (loop state).finalState := by
  rw [loop]
  split
  · rename_i active
    exact loop_stopped (step state)
  · rename_i stopped
    exact stopped
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_reconstruction (state : State) :
    product (loop state).entries * denote (loop state).finalState.algebra.current = denote state.algebra.current := by
  rw [loop]
  split
  · rename_i active
    have tail := loop_reconstruction (step state)
    split_ifs with unit
    · change product (loop (step state)).entries * denote (loop (step state)).finalState.algebra.current = _
      rw [tail]
      have preserved := step_reconstruction state
      rw [unit, denote_one, one_mul] at preserved
      exact preserved
    · change (denote (layer state) * product (loop (step state)).entries) *
        denote (loop (step state)).finalState.algebra.current = _
      rw [mul_assoc, tail]
      exact step_reconstruction state
  · simp only [product, one_mul]
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_classified (state : State) : ∀ entry ∈ (loop state).entries, Classified entry := by
  rw [loop]
  split
  · rename_i active
    intro entry member
    split_ifs at member with unit
    · exact loop_classified (step state) entry member
    · rcases List.mem_cons.mp member with same | later
      · subst entry
        exact layer_classified state unit
      · exact loop_classified (step state) entry later
  · simp only [List.not_mem_nil, false_implies, implies_true]
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_index (state : State) :
    (loop state).finalState.algebra.degree = state.algebra.degree + (loop state).rounds := by
  rw [loop]
  split
  · rename_i active
    change (loop (step state)).finalState.algebra.degree = state.algebra.degree + ((loop (step state)).rounds + 1)
    rw [loop_index (step state), step_degree]
    omega
  · simp only [Nat.add_zero]
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_rounds_bound (state : State) : (loop state).rounds ≤ measure state := by
  rw [loop]
  split
  · rename_i active
    have tail := loop_rounds_bound (step state)
    have strict := measure_decreases state active
    change (loop (step state)).rounds + 1 ≤ measure state
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_entry_bounds (state : State) : ∀ entry ∈ (loop state).entries,
    state.algebra.degree ≤ entry.2 ∧ entry.2 < (loop state).finalState.algebra.degree := by
  rw [loop]
  split
  · rename_i active
    intro entry member
    have nextIndex := step_degree state
    split_ifs at member with unit
    · have bound := loop_entry_bounds (step state) entry member
      exact ⟨by omega, bound.2⟩
    · rcases List.mem_cons.mp member with same | later
      · subst entry
        have finalIndex := loop_index (step state)
        exact ⟨le_rfl, by change state.algebra.degree < (loop (step state)).finalState.algebra.degree; omega⟩
      · have bound := loop_entry_bounds (step state) entry later
        exact ⟨by omega, bound.2⟩
  · simp only [List.not_mem_nil, false_implies, implies_true]
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem tail_irreducible (state : State) (nonunit : (loop state).finalState.algebra.current ≠ [1]) :
    Irreducible (denote (loop state).finalState.algebra.current) := by
  have stopped := loop_stopped state
  have bound : (denote (loop state).finalState.algebra.current).natDegree <
      2 * (loop state).finalState.algebra.degree := by
    exact Nat.lt_of_not_ge (fun active => stopped ((running_iff (loop state).finalState).mpr active))
  exact ddfTail_irreducible (loop state).finalState.algebra
    (fun one => nonunit ((canonical_one_iff _ (loop state).finalState.canonical).mpr one)) bound

def terminalEntry (state : State) : List Entry :=
  let final := (loop state).finalState.algebra.current
  if final = [1] then [] else [(final, final.length - 1)]

def factorDegrees (state : State) : List Entry :=
  let result := loop state
  let final := result.finalState.algebra.current
  result.entries ++ (if final = [1] then [] else [(final, final.length - 1)])

theorem factorDegrees_eq (state : State) : factorDegrees state = (loop state).entries ++ terminalEntry state := rfl

theorem terminal_classified (state : State) : ∀ entry ∈ terminalEntry state, Classified entry := by
  dsimp only [terminalEntry]
  split
  · simp only [List.not_mem_nil, false_implies, implies_true]
  · rename_i nonunit
    intro entry member
    have same : entry = ((loop state).finalState.algebra.current,
        (loop state).finalState.algebra.current.length - 1) := List.mem_singleton.mp member
    subst entry
    let final := (loop state).finalState
    have irreducible := tail_irreducible state nonunit
    have degree : final.algebra.current.length - 1 = (denote final.algebra.current).natDegree := by
      rw [current_length]
      omega
    refine ⟨final.algebra.currentMonic, final.algebra.currentSquarefree, final.canonical, nonunit, ?_, ?_⟩
    · rw [degree]
      exact irreducible.natDegree_pos
    · intro factor factorIrreducible divides
      rw [degree]
      exact natDegree_eq_of_degree_eq (degree_eq_degree_of_associated
        (factorIrreducible.associated_of_dvd irreducible divides))

theorem total_reconstruction (state : State) : product (factorDegrees state) = denote state.algebra.current := by
  have appendProduct (front back : List Entry) : product (front ++ back) = product front * product back := by
    induction front with
    | nil => simp only [List.nil_append, product, one_mul]
    | cons head tail ih => simp only [List.cons_append, product, ih, mul_assoc]
  rw [factorDegrees_eq, appendProduct]
  have terminalProduct : product (terminalEntry state) = denote (loop state).finalState.algebra.current := by
    dsimp only [terminalEntry]
    split
    · rename_i unit
      simp only [product, unit, denote_one]
    · simp only [product, mul_one]
  rw [terminalProduct]
  exact loop_reconstruction state

theorem total_classified (state : State) : ∀ entry ∈ factorDegrees state, Classified entry := by
  intro entry member
  rcases List.mem_append.mp member with scanned | terminal
  · exact loop_classified state entry scanned
  · exact terminal_classified state entry terminal

end Cryptopals.DdfCachedLoop63
