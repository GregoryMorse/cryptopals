import CheckReturnExecution

/-! Partial output arrays in the four-list layout. The completed
    snapshot is an index of the proof. Only the current lists are saved. -/

set_option autoImplicit false

namespace Cryptopals.ReturnBuffers

open PaddingIntervals PaddingOracleHostMerge PaddingRefinementWork47
open IntervalStorage LiveRefinement

variable {d : ℕ} {a : Interval} {xs ys : List Interval} {s t : Snapshot}

/-- The sorted suffix can be retained during insertion. At any cursor
    the two pieces and the pending element use one array in total. -/
def insertion (a : Interval) (xs : List Interval) (cursor : ℕ) :=
  xs.take cursor ++ [a] ++ xs.drop cursor

theorem insertion_length (a : Interval) (xs : List Interval) (cursor : ℕ) :
    (insertion a xs cursor).length = xs.length + 1 := by
  simp only [insertion,List.length_append,List.length_take,List.length_drop,
    List.length_singleton]
  omega

theorem insertion_member (a x : Interval) (xs : List Interval) (cursor : ℕ) :
    x ∈ insertion a xs cursor ↔ x = a ∨ x ∈ xs := by
  have split : x ∈ xs.take cursor ∨ x ∈ xs.drop cursor ↔ x ∈ xs := by
    rw [← List.mem_append,List.take_append_drop]
  simp only [insertion,List.mem_append,List.mem_singleton]
  rw [← split]
  tauto

theorem insertion_realized (a : Interval) (xs : List Interval) :
    ∃ i ≤ xs.length, insertInterval a xs = insertion a xs i := by
  induction xs with
  | nil => exact ⟨0,le_rfl,rfl⟩
  | cons x xs ih =>
    rw [insertInterval]
    split
    · exact ⟨0,Nat.zero_le _,rfl⟩
    · obtain ⟨i,le,eq⟩ := ih
      rw [eq]
      exact ⟨i+1,Nat.succ_le_succ le,by simp [insertion]⟩

/-- Each merge step either keeps the size or adds one element.
    The new right endpoint is the maximum of two represented endpoints. -/
theorem merge_one (parts : Digits d xs)
    (one : 0 < a.1 ∧ a.1 ≤ a.2 ∧ a.2 < (2:ℕ)^d) :
    Digits d (mergeStep xs a) ∧ (mergeStep xs a).length ≤ xs.length+1 := by
  cases xs with
  | nil => exact ⟨fun i hi => (List.mem_singleton.mp hi).symm ▸ one,le_rfl⟩
  | cons x xs =>
    have start := parts x (by simp)
    rw [mergeStep]
    split
    · refine ⟨?_,by simp⟩
      intro i hi
      rcases List.mem_cons.mp hi with rfl|tail
      · simp only
        omega
      · exact parts _ (List.mem_cons_of_mem _ tail)
    · refine ⟨?_,le_rfl⟩
      intro i hi
      rcases List.mem_cons.mp hi with rfl|tail
      · exact one
      · exact parts _ tail

theorem fold_bound (parts : Digits d xs) (incoming : Digits d ys) :
    Digits d (ys.foldl mergeStep xs) ∧
      (ys.foldl mergeStep xs).length ≤ xs.length+ys.length := by
  induction ys generalizing xs with
  | nil => exact ⟨parts,le_rfl⟩
  | cons a ys ih =>
    obtain ⟨valid,le⟩ := merge_one parts (incoming a (by simp))
    obtain ⟨endpoints,count⟩ := ih valid (fun i hi => incoming i (List.mem_cons_of_mem _ hi))
    rw [List.foldl_cons,List.length_cons]
    exact ⟨endpoints,by omega⟩

def merged (xs : List Interval) (k : ℕ) := (xs.take k).foldl mergeStep []

theorem merge_bound (full : Buffer d xs) (k : ℕ) :
    Digits d (merged xs k) ∧ (merged xs k).length ≤ 185 := by
  have initial : Digits d [] := by simp [Digits]
  have chunk : Digits d (xs.take k) := fun i hi => full.1 i (List.mem_of_mem_take hi)
  obtain ⟨digits,bound⟩ := fold_bound initial chunk
  simp only [List.length_nil,Nat.zero_add,List.length_take] at bound
  exact ⟨digits,bound.trans ((min_le_right _ _).trans full.2.1)⟩

theorem merge_complete (xs : List Interval) :
    (merged xs xs.length).reverse = mergeSorted xs := by
  simp [merged,mergeSorted]

/-- Before the next state is committed, its space can hold the reversed
    merge accumulator. No counters of the future state are needed. -/
def working (s : Snapshot) (raw sorted acc : List Interval) : Snapshot :=
  ⟨s.before,raw,sorted,{s.before with intervals := acc}⟩

inductive Partial (s : Snapshot) : Snapshot → Prop
  | idle : Partial s (working s [] [] [])
  | emit (k : ℕ) : Partial s (working s (s.raw.take k) [] [])
  | sort (k : ℕ) : Partial s (working s s.raw (sortIntervals (s.raw.drop k)) [])
  | insert {k : ℕ} {a : Interval} {xs : List Interval}
      (rest : s.raw.drop k = a::xs) (i : ℕ) :
      Partial s (working s s.raw (insertion a (sortIntervals xs) i) [])
  | merge (k : ℕ) : Partial s (working s s.raw s.sorted (merged s.sorted k))
  | reverse (k : ℕ) :
      Partial s (working s s.raw s.sorted (merged s.sorted k).reverse)
  | commit : Partial s s

theorem working_valid (full : Valid d s) {raw sorted acc : List Interval}
    (hraw : Buffer d raw) (hsorted : Buffer d sorted) (digits : Digits d acc)
    (length : acc.length ≤ 185) : Valid d (working s raw sorted acc) :=
  ⟨full.old,hraw,hsorted,⟨digits,length,full.old.prev,full.old.count,full.old.peak⟩⟩

theorem partial_valid (full : Valid d s) (part : Partial s t) : Valid d t := by
  have zero : Buffer d [] := by simp [Buffer,Digits,packed]
  cases part with
  | idle => exact working_valid full zero zero zero.1 zero.2.1
  | emit k =>
    have raw := buffer_partial (ys := s.raw.take k) full.raw
      (fun _ h => List.mem_of_mem_take h) (by simp)
    exact working_valid full raw zero zero.1 zero.2.1
  | sort k =>
    refine working_valid full full.raw (buffer_partial full.raw ?_ ?_) zero.1 zero.2.1
    · intro i hi
      exact List.mem_of_mem_drop ((sortIntervals_mem i _).mp hi)
    · rw [sortIntervals_length,List.length_drop]
      omega
  | @insert k a xs rest i =>
    refine working_valid full full.raw (buffer_partial full.raw ?_ ?_) zero.1 zero.2.1
    · intro x hx
      apply List.mem_of_mem_drop (i := k)
      rw [rest,List.mem_cons,← sortIntervals_mem x xs]
      exact (insertion_member _ _ _ _).mp hx
    · have eq := congrArg List.length rest
      rw [List.length_drop,List.length_cons] at eq
      rw [insertion_length,sortIntervals_length]
      omega
  | merge k =>
    obtain ⟨digits,length⟩ := merge_bound full.sorted k
    exact working_valid full full.raw full.sorted digits length
  | reverse k =>
    obtain ⟨digits,length⟩ := merge_bound full.sorted k
    exact working_valid full full.raw full.sorted (fun i hi => digits i (List.mem_reverse.mp hi))
      (by rw [List.length_reverse]; exact length)
  | commit => exact full

#print axioms insertion_length
#print axioms insertion_member
#print axioms insertion_realized
#print axioms merge_one
#print axioms fold_bound
#print axioms merge_bound
#print axioms merge_complete
#print axioms working_valid
#print axioms partial_valid

end Cryptopals.ReturnBuffers
