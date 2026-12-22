import CheckHostAdmission
import CheckIntervalGrowth

/-! Prefix accounting. The outside observer starts at zero and the
    answering function is total. A guard refusal is a separate event
    from a final successful call that consumes the remaining allowance. -/

set_option autoImplicit false

namespace Cryptopals.HostCounters

open HostAdmission PaddingOracleSourceTrace PaddingSourceController

variable {limit q r i j k n : ℕ}

structure Pair where
  localCount : ℕ
  observed : ℕ

/-- Two increments with one guard. Labels can record any returned value. -/
def tick (limit : ℕ) (p : Pair) : Option Pair :=
  if p.localCount ≥ limit then none else some ⟨p.localCount+1,p.observed+1⟩

def same (q : ℕ) : Pair := ⟨q,q⟩

theorem refusal (spent : q ≤ limit) : tick limit (same q) = none ↔ q = limit := by
  simp [tick,same]
  omega

theorem increment (room : q < limit) : tick limit (same q) = some (same (q+1)) := by
  simp [tick,same,not_le.mpr room]

/-- Every label here stands for a completed call. The relation keeps
    the label order and has no rule for adding a label on refusal. -/
inductive Block {α : Type} (limit : ℕ) : Pair → List α → Pair → Prop
  | empty (p) : Block limit p [] p
  | next {p t u : Pair} {xs : List α} (x : α)
      (paid : tick limit p = some t) (later : Block limit t xs u) :
      Block limit p (x::xs) u

variable {α : Type} {xs ys : List α} {out : Pair}

theorem exact_block (start : q ≤ limit) :
    Block limit (same q) xs out ↔ q+xs.length ≤ limit ∧ out = same (q+xs.length) := by
  induction xs generalizing q with
  | nil =>
    simp only [List.length_nil,Nat.add_zero, start,true_and]
    constructor
    · intro h; cases h; rfl
    · rintro rfl; exact .empty _
  | cons x tail ih =>
    rw [List.length_cons,show q+(tail.length+1) = q+1+tail.length by omega]
    constructor
    · intro h
      cases h with
      | next _ paid later =>
        have lt : q < limit := by
          by_contra fail
          rw [(refusal start).mpr (by omega)] at paid
          cases paid
        rw [increment lt] at paid
        cases paid
        exact (ih lt).mp later
    · rintro ⟨bound,rfl⟩
      exact .next x (increment (by omega)) ((ih (by omega)).mpr ⟨bound,rfl⟩)

theorem split (start : q ≤ limit) :
    Block limit (same q) (xs++ys) out ↔
      Block limit (same q) xs (same (q+xs.length)) ∧
      Block limit (same (q+xs.length)) ys out := by
  rw [exact_block start, List.length_append, ← Nat.add_assoc,exact_block start]
  by_cases room : q+xs.length ≤ limit
  · simp [exact_block room,room]
  · have no : ¬ q+xs.length+ys.length ≤ limit := by omega
    simp [room,no]

theorem silent_refusal (start : q ≤ limit) (done : Block limit (same q) xs out) :
    tick limit out = none ↔ q+xs.length = limit := by
  obtain ⟨le,rfl⟩ := (exact_block start).mp done
  exact refusal le

theorem first_overrun (start : q ≤ limit) (more : limit < q+xs.length) :
    ∃ pre post x, xs = pre ++ x::post ∧
      Block limit (same q) pre (same limit) ∧ tick limit (same limit) = none ∧
      ∀ p, ¬Block limit (same q) xs p := by
  let k := limit-q
  have bound : k < xs.length := by unfold k; omega
  have len : q+(xs.take k).length = limit := by
    rw [List.length_take, min_eq_left bound.le]
    exact Nat.add_sub_of_le start
  have tail : xs.drop k ≠ [] := by
    intro eq
    have length := congrArg List.length eq
    rw [List.length_drop,List.length_nil] at length
    omega
  cases eq : xs.drop k with
  | nil => exact False.elim (tail eq)
  | cons x rest =>
    refine ⟨xs.take k,rest,x,?_,(exact_block start).mpr ⟨len.le,by rw [len]⟩,
      (refusal le_rfl).mpr rfl,?_⟩
    · rw [← eq, List.take_append_drop]
    · intro p h
      exact more.not_ge ((exact_block start).mp h).1

theorem running (cap : limit ≤ 2000000) (start : q ≤ limit)
    (done : Block limit (same q) xs out) (i : ℕ) (le : i ≤ xs.length) :
    Block limit (same q) (xs.take i) (same (q+i)) ∧
    signed (q+i) = (q : ℤ)+i ∧
    (i < xs.length → tick limit (same (q+i)) = some (same (q+i+1)) ∧
      signed (q+i+1) = (q : ℤ)+i+1) := by
  have count := ((exact_block start).mp done).1
  rw [exact_block start,List.length_take,min_eq_left le]
  refine ⟨⟨by omega,rfl⟩,?_,fun lt => ⟨increment (by omega),?_⟩⟩
  all_goals rw [cast_exact (by omega)]; omega

/-- The order of responses is retained when a list is split at the last
    committed step. Failed work may have a nonempty trailing block. -/
theorem committed_tail (cap : limit ≤ 2000000) (bound : q+j+k ≤ limit)
    (committed : xs.length = j) (trailing : ys.length = k) :
    Block limit (same q) xs (same (q+j)) ∧
    Block limit (same (q+j)) ys (same (q+j+k)) ∧
    Block limit (same q) (xs++ys) (same (q+j+k)) ∧
    signed (q+j+k) = ((q+j+k : ℕ) : ℤ) ∧
    (tick limit (same (q+j+k)) = none ↔ q+j+k = limit) := by
  have le : q ≤ limit := by omega
  have more : q+j ≤ limit := by omega
  rw [exact_block le,exact_block more,exact_block le,List.length_append,committed,trailing,
    ← Nat.add_assoc]
  exact ⟨⟨more,rfl⟩,⟨bound,rfl⟩,⟨bound,rfl⟩,cast_exact (by omega),refusal bound⟩

/-- The local round count starts at zero independently of the initial
    call count. The maximum is over committed lists, including the seed. -/
structure Stats where
  rounds : ℕ
  peak : ℕ

def update (s : Stats) (a : Step) : Stats :=
  ⟨s.rounds+1,max s.peak a.after.length⟩

theorem rounds (s : Stats) (steps : List Step) :
    (steps.foldl update s).rounds = s.rounds + steps.length := by
  induction steps generalizing s with
  | nil => simp
  | cons a rest ih =>
    rw [List.foldl_cons,ih,List.length_cons]
    simp only [update]
    omega

theorem peak_iff (s : Stats) (steps : List Step) (k : ℕ) :
    (steps.foldl update s).peak ≤ k ↔ s.peak ≤ k ∧ ∀ a ∈ steps, a.after.length ≤ k := by
  induction steps generalizing s with
  | nil => simp
  | cons a rest ih =>
    rw [List.foldl_cons,ih]
    simp only [update,max_le_iff,List.forall_mem_cons,and_assoc]

theorem stats_state (st : State) (steps : List Step) (r : ℕ) :
    steps.foldl update ⟨r,st.maximum⟩ =
      ⟨r+steps.length,(steps.foldl nextState st).maximum⟩ := by
  induction steps generalizing st r with
  | nil => rfl
  | cons a rest ih =>
    simp only [List.foldl_cons,List.length_cons]
    rw [show update ⟨r,st.maximum⟩ a = ⟨r+1,(nextState st a).maximum⟩ by rfl, ih,
      show r+1+rest.length = r+(rest.length+1) by omega]

theorem stats_seed (b : ℤ) (initial : ℕ) (steps : List Step) :
    steps.foldl update ⟨0,1⟩ = ⟨steps.length,(steps.foldl nextState (initialState b initial)).maximum⟩ := by
  simpa only [initialState,Nat.zero_add] using stats_state (initialState b initial) steps 0

#print axioms refusal
#print axioms increment
#print axioms exact_block
#print axioms split
#print axioms silent_refusal
#print axioms first_overrun
#print axioms running
#print axioms committed_tail
#print axioms rounds
#print axioms peak_iff
#print axioms stats_state
#print axioms stats_seed

end Cryptopals.HostCounters
