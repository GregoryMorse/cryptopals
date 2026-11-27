import EdfWork63

set_option autoImplicit false
set_option Elab.async false

/-! Count leaf-list append cells in the actual `EdfSource63.run` tree,
then combine them with its checked seed-test and split counts. -/
namespace Cryptopals.PolynomialCheckedSourceEdfAppendWork63

open GF128WordPolynomial GF128WordEDF EdfProperGcd63 EdfSource63 EdfWork63

def appendWork (state : EDFBucket) : Nat :=
  match found : selectSeed state with
  | none => 0
  | some seed =>
      let children := construct state seed (select_sound state seed found)
      (run children.left).leaves.length +
        appendWork children.left + appendWork children.right
  termination_by (denote state.value).natDegree
  decreasing_by
    · exact (construct state seed (select_sound state seed found)).left_strict
    · exact (construct state seed (select_sound state seed found)).right_strict

theorem append_work_at_none (state : EDFBucket)
    (exhausted : selectSeed state = none) : appendWork state = 0 := by
  rw [appendWork]
  split
  · rfl
  · rename_i seed found
    rw [exhausted] at found
    cases found

theorem append_work_at_some (state : EDFBucket)
    (seed : List GF128Bit.Word) (found : selectSeed state = some seed) :
    appendWork state =
      let children := construct state seed (select_sound state seed found)
      (run children.left).leaves.length +
        appendWork children.left + appendWork children.right := by
  rw [appendWork]
  split
  · rename_i exhausted
    rw [exhausted] at found
    cases found
  · rename_i other selected
    have same := Option.some.inj (selected.symm.trans found)
    subst other
    rfl

theorem run_leaves_le_degree (state : EDFBucket) :
    (run state).leaves.length ≤ (denote state.value).natDegree := by
  have count := run_leaf_count state
  have positive := state.degreePositive
  nlinarith

theorem append_work_tree_bound (state : EDFBucket) :
    appendWork state ≤
      (run state).splits * (denote state.value).natDegree := by
  cases found : selectSeed state with
  | none =>
      rw [append_work_at_none state found, run_at_none state found]
      exact Nat.zero_le _
  | some seed =>
      let children := construct state seed (select_sound state seed found)
      have left := append_work_tree_bound children.left
      have right := append_work_tree_bound children.right
      have leftDegree := children.left_strict
      have rightDegree := children.right_strict
      have head := run_leaves_le_degree children.left
      have leftMono : (run children.left).splits *
          (denote children.left.value).natDegree ≤
            (run children.left).splits * (denote state.value).natDegree :=
        Nat.mul_le_mul_left _ (by omega)
      have rightMono : (run children.right).splits *
          (denote children.right.value).natDegree ≤
            (run children.right).splits * (denote state.value).natDegree :=
        Nat.mul_le_mul_left _ (by omega)
      rw [append_work_at_some state seed found, run_at_some state seed found]
      change (run children.left).leaves.length + appendWork children.left +
          appendWork children.right ≤
        ((run children.left).splits + (run children.right).splits + 1) *
          (denote state.value).natDegree
      nlinarith
  termination_by (denote state.value).natDegree
  decreasing_by
    all_goals first | exact children.left_strict | exact children.right_strict

theorem append_work_degree_bound (state : EDFBucket) :
    appendWork state ≤
      ((denote state.value).natDegree - 1) *
        (denote state.value).natDegree := by
  have splits := run_split_bound state
  exact (append_work_tree_bound state).trans
    (Nat.mul_le_mul_right _ (by omega :
      (run state).splits ≤ (denote state.value).natDegree - 1))

def sourceListedWork (state : EDFBucket) : Nat :=
  gcdWork state + appendWork state + (run state).splits

def sourceListedCap (degree : Nat) : Nat :=
  (degree - 1) * (136 + 128 * degree) +
    (degree - 1) * degree + (degree - 1)

theorem source_listed_work_le (state : EDFBucket) :
    sourceListedWork state ≤
      sourceListedCap (denote state.value).natDegree := by
  have gcd := gcd_work_degree_bound state
  have append := append_work_degree_bound state
  have splits := run_split_bound state
  unfold sourceListedWork sourceListedCap
  omega

end Cryptopals.PolynomialCheckedSourceEdfAppendWork63
