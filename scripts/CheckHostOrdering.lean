import CheckReturnBuffers

/-! Left-to-right insertion with a backwards cursor, and a forward
    accumulator for merging. Keep duplicate endpoints in the sort. -/

set_option autoImplicit false

namespace Cryptopals.HostOrdering

open PaddingIntervals PaddingOracleHostMerge ReturnBuffers

variable {a b c : Interval} {xs ys : List Interval}

def beforeEq (a b : Interval) := ¬ lexBefore b a

theorem trans (ab : beforeEq a b) (bc : beforeEq b c) : beforeEq a c := by
  unfold beforeEq lexBefore at *
  omega

theorem antisym (ab : beforeEq a b) (ba : beforeEq b a) : a = b := by
  unfold beforeEq lexBefore at *
  exact Prod.ext (by omega) (by omega)

theorem ascending (a : Interval) (ordered : xs.Pairwise beforeEq) :
    (insertInterval a xs).Pairwise beforeEq ∧ (insertInterval a xs).Perm (a::xs) := by
  induction xs with
  | nil => simp [insertInterval]
  | cons x tail ih =>
    obtain ⟨le,rest⟩ := List.pairwise_cons.mp ordered
    rw [insertInterval]
    split
    next less =>
      have ax : beforeEq a x := by unfold beforeEq lexBefore at *; omega
      refine ⟨List.pairwise_cons.mpr ⟨?_,ordered⟩,.refl _⟩
      intro b hb
      rcases List.mem_cons.mp hb with rfl|inside
      · exact ax
      · exact trans ax (le b inside)
    next ge =>
      obtain ⟨sorted,perm⟩ := ih rest
      refine ⟨List.pairwise_cons.mpr ⟨?_,sorted⟩,(perm.cons x).trans (.swap a x _)⟩
      intro b hb
      rcases List.mem_cons.mp (perm.mem_iff.mp hb) with rfl|inside
      · exact ge
      · exact le b inside

theorem model (xs : List Interval) :
    (sortIntervals xs).Pairwise beforeEq ∧ (sortIntervals xs).Perm xs := by
  induction xs with
  | nil => simp [sortIntervals]
  | cons a xs ih =>
    obtain ⟨order,perm⟩ := ascending a ih.1
    exact ⟨order,perm.trans (ih.2.cons a)⟩

theorem reference (order : ys.Pairwise beforeEq) (same : ys.Perm xs) :
    ys = sortIntervals xs :=
  List.Perm.eq_of_pairwise (fun _ _ _ _ => antisym) order (model xs).1
    (same.trans (model xs).2.symm)

/-- Scanning the end of the array is scanning the front of its reverse.
    Only a strict comparison moves the cursor. -/
def push (a : Interval) : List Interval → List Interval
  | [] => [a]
  | x::rest => if lexBefore a x then x::push a rest else a::x::rest

def cursor (a : Interval) : List Interval → ℕ
  | [] => 0
  | x::rest => if lexBefore a x then cursor a rest else rest.length+1

theorem cursor_correct (a : Interval) (xs : List Interval) :
    cursor a xs ≤ xs.length ∧
    (push a xs).reverse = insertion a xs.reverse (cursor a xs) := by
  induction xs with
  | nil => exact ⟨le_rfl,rfl⟩
  | cons x rest ih =>
    rw [push,cursor]
    by_cases test : lexBefore a x
    · simp only [test,ite_true,List.length_cons,List.reverse_cons,ih.2]
      have k : cursor a rest ≤ rest.reverse.length := by simpa using ih.1
      refine ⟨by omega,?_⟩
      simp only [insertion,List.take_append_of_le_length k,List.drop_append_of_le_length k,
        List.append_assoc]
    · have last : ∀ ys, insertion a ys ys.length = ys ++ [a] := by
        intro ys
        simp [insertion]
      simp only [test,ite_false,List.length_cons,le_refl,true_and]
      rw [List.reverse_cons,← last (x::rest).reverse,List.length_reverse,List.length_cons]

def descending (x y : Interval) := beforeEq y x

theorem backward (a : Interval) (ordered : xs.Pairwise descending) :
    (push a xs).Pairwise descending ∧ (push a xs).Perm (a::xs) := by
  induction xs with
  | nil => simp [push]
  | cons x rest ih =>
    obtain ⟨le,tail⟩ := List.pairwise_cons.mp ordered
    rw [push]
    split
    next less =>
      obtain ⟨sorted,perm⟩ := ih tail
      refine ⟨List.pairwise_cons.mpr ⟨?_,sorted⟩,(perm.cons x).trans (.swap a x _)⟩
      intro y hy
      rcases List.mem_cons.mp (perm.mem_iff.mp hy) with rfl|inside
      · unfold descending beforeEq lexBefore at *
        omega
      · exact le y inside
    next ge =>
      refine ⟨List.pairwise_cons.mpr ⟨?_,ordered⟩,.refl _⟩
      intro y hy
      rcases List.mem_cons.mp hy with rfl|inside
      · exact ge
      · exact trans (le y inside) ge

def place (xs : List Interval) (a : Interval) :=
  insertion a xs (cursor a xs.reverse)

theorem place_correct (a : Interval) (ordered : xs.Pairwise beforeEq) :
    (place xs a).Pairwise beforeEq ∧ (place xs a).Perm (a::xs) := by
  have rev : xs.reverse.Pairwise descending := List.pairwise_reverse.mpr ordered
  obtain ⟨sorted,perm⟩ := backward a rev
  have eq := (cursor_correct a xs.reverse).2
  rw [List.reverse_reverse] at eq
  rw [place,← eq]
  exact ⟨List.pairwise_reverse.mpr sorted,
    (List.reverse_perm _).trans (perm.trans ((List.reverse_perm xs).cons _))⟩

theorem manual_fold (ordered : ys.Pairwise beforeEq) :
    (xs.foldl place ys).Pairwise beforeEq ∧ (xs.foldl place ys).Perm (xs++ys) := by
  induction xs generalizing ys with
  | nil => exact ⟨ordered,.refl _⟩
  | cons a rest ih =>
    obtain ⟨order,perm⟩ := place_correct a ordered
    obtain ⟨sorted,all⟩ := ih order
    refine ⟨sorted,all.trans ((perm.append_left _).trans ?_)⟩
    exact List.perm_middle

theorem manual_sort (xs : List Interval) : xs.foldl place [] = sortIntervals xs := by
  obtain ⟨order,perm⟩ := manual_fold (xs := xs) (ys := []) (by simp)
  exact reference order (by simpa using perm)

def appendOrExtend (out : List Interval) (a : Interval) :=
  match out.getLast? with
  | none => [a]
  | some last =>
    if a.1 ≤ last.2 + 1 then out.dropLast ++ [(last.1,max last.2 a.2)]
    else out ++ [a]

theorem merge_step (rev : List Interval) (a : Interval) :
    appendOrExtend rev.reverse a = (mergeStep rev a).reverse := by
  cases rev with
  | nil => rfl
  | cons y ys =>
    by_cases test : a.1 ≤ y.2+1 <;> simp [appendOrExtend,mergeStep,test]

theorem merge_fold (xs rev : List Interval) :
    xs.foldl appendOrExtend rev.reverse = (xs.foldl mergeStep rev).reverse := by
  induction xs generalizing rev with
  | nil => rfl
  | cons a rest ih => rw [List.foldl_cons,merge_step,List.foldl_cons,ih]

theorem manual_merge (xs : List Interval) :
    (xs.foldl place []).foldl appendOrExtend [] = mergeSorted (sortIntervals xs) := by
  rw [manual_sort]
  exact merge_fold _ []

theorem reference_merge (order : ys.Pairwise beforeEq) (same : ys.Perm xs) :
    ys.foldl appendOrExtend [] = mergeSorted (sortIntervals xs) := by
  rw [reference order same]
  exact merge_fold _ []

theorem seeded (x : Interval) (xs : List Interval) :
    xs.foldl appendOrExtend [x] = mergeSorted (x::xs) :=
  merge_fold xs [x]

#print axioms trans
#print axioms antisym
#print axioms ascending
#print axioms model
#print axioms reference
#print axioms cursor_correct
#print axioms backward
#print axioms place_correct
#print axioms manual_fold
#print axioms manual_sort
#print axioms merge_step
#print axioms merge_fold
#print axioms manual_merge
#print axioms reference_merge
#print axioms seeded

end Cryptopals.HostOrdering
