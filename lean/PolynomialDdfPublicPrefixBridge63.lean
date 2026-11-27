import DdfCachedLoop63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialDdfPublicPrefixBridge63

open GF128WordFrobenius DdfCachedState63 DdfCachedLoop63

/-- The public DDF recurrence, retaining exactly its nonunit degree buckets. -/
def publicBuckets : Nat → DDFState → List DdfCachedLoop63.Entry
  | 0, _ => []
  | rounds + 1, state =>
      let rest := publicBuckets rounds (ddfStep state)
      if ddfBucket state = [1] then rest else (ddfBucket state, state.degree) :: rest

/-- The cached controller ends at the same algebraic state as its number of
    public DDF rounds. This does not assume that its stopping point is the
    public routine's full fixed-round budget. -/
theorem loop_final_eq_public_iter (state : State) :
    (loop state).finalState.algebra = ddfIter (loop state).rounds state.algebra := by
  rw [loop]
  split
  · rename_i active
    have tail := loop_final_eq_public_iter (step state)
    change (loop (step state)).finalState.algebra =
      ddfIter ((loop (step state)).rounds + 1) state.algebra
    simpa only [ddfIter, step_algebra] using tail
  · rfl
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

/-- Its emitted cached buckets are the exact public DDF prefix, including
    omission of unit buckets and preservation of degree labels. -/
theorem loop_entries_eq_public_prefix (state : State) :
    (loop state).entries = publicBuckets (loop state).rounds state.algebra := by
  rw [loop]
  split
  · rename_i active
    have tail := loop_entries_eq_public_prefix (step state)
    change (if layer state = [1] then (loop (step state)).entries
      else (layer state, state.algebra.degree) :: (loop (step state)).entries) =
      publicBuckets ((loop (step state)).rounds + 1) state.algebra
    simp only [publicBuckets, ← step_algebra, ← layer_eq]
    rw [tail]
  · rfl
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

/-- Splitting a public DDF run at any round preserves the ordered buckets. -/
theorem public_buckets_add (left right : Nat) (state : DDFState) :
    publicBuckets (left + right) state =
      publicBuckets left state ++ publicBuckets right (ddfIter left state) := by
  induction left generalizing state with
  | zero => simp [publicBuckets, ddfIter]
  | succ left ih =>
      simp only [Nat.succ_add, publicBuckets, ddfIter]
      split <;> simp only [ih, List.cons_append]

theorem loop_rounds_le_current_degree (state : State) :
    (loop state).rounds ≤ (GF128WordPolynomial.denote state.algebra.current).natDegree := by
  have bound := loop_rounds_bound state
  unfold DdfCachedLoop63.measure at bound
  rw [current_length] at bound
  have positive := state.algebra.degreePositive
  omega

/-- The public run splits exactly at the cached controller's stopping round.
    The remaining suffix is isolated rather than assumed to equal its
    irreducible terminal entry. -/
theorem public_buckets_split_at_cached_stop (state : State) :
    publicBuckets (GF128WordPolynomial.denote state.algebra.current).natDegree
      state.algebra =
      (loop state).entries ++
        publicBuckets
          ((GF128WordPolynomial.denote state.algebra.current).natDegree -
            (loop state).rounds)
          (loop state).finalState.algebra := by
  have rounds := loop_rounds_le_current_degree state
  have split := public_buckets_add (loop state).rounds
    ((GF128WordPolynomial.denote state.algebra.current).natDegree -
      (loop state).rounds) state.algebra
  rw [Nat.add_sub_of_le rounds] at split
  rw [← loop_entries_eq_public_prefix state,
    ← loop_final_eq_public_iter state] at split
  exact split

theorem factor_degrees_eq_public_prefix_tail (state : State) :
    factorDegrees state =
      publicBuckets (loop state).rounds state.algebra ++ terminalEntry state := by
  rw [factorDegrees_eq, loop_entries_eq_public_prefix]

end Cryptopals.PolynomialDdfPublicPrefixBridge63
