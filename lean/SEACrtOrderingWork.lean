import SEAControllerFallback
import SchoofCrtStepWork

set_option autoImplicit false
set_option Elab.async false

/-! Manual stable descending candidate-count sort. Tail-first insertion
matches processing the input from right to left. Equal keys are inserted
before the sorted tail, preserving the original equal-key subsequence.
Every comparison, iterator control and worst-case insertion copy is paid. -/
namespace Cryptopals.SEACrtOrderingWork

open SEAControllerFallback SchoofCrtStepWork

def key (item : Observation) : Nat := item.candidates.length

structure Report where
  values : List Observation
  comparisons : Nat
  work : Nat

def administration (limit : Nat) : Nat := 3 * (2 * (limit.size + 2) + 1)^2 + 10

def insert (limit : Nat) (item : Observation) : List Observation → Report
  | [] => ⟨[item], 0, 1⟩
  | head :: rest =>
      let paid := charge (key item) (key head) + administration limit
      if key head ≤ key item then ⟨item :: head :: rest, 1, paid + 2 * (head :: rest).length + 4⟩ else
        let later := insert limit item rest
        ⟨head :: later.values, later.comparisons + 1, paid + later.work + 3⟩

def sort (limit : Nat) : List Observation → Report
  | [] => ⟨[], 0, 1⟩
  | item :: rest =>
      let tail := sort limit rest
      let inserted := insert limit item tail.values
      ⟨inserted.values, tail.comparisons + inserted.comparisons,
        tail.work + inserted.work + administration limit + 3⟩

def compute (observations : List Observation) : Report :=
  let result := sort observations.length observations
  {result with work := result.work + 2 * observations.length + 8}

def keyBits : List Observation → Nat
  | [] => 0
  | item :: rest => max (key item).size (keyBits rest)

def unitBudget (bits limit : Nat) : Nat := (2 * bits + 1)^2 + administration limit
def insertBudget (bits limit count : Nat) : Nat := count * (unitBudget bits limit + 3) + 2 * (count + 1) + 4
def rowsBudget (bits limit count : Nat) : Nat :=
  count * (insertBudget bits limit limit + administration limit + 3) + 1
def budget (observations : List Observation) : Nat :=
  rowsBudget (keyBits observations) observations.length observations.length + 2 * observations.length + 8

def Ordered (observations : List Observation) : Prop := observations.Pairwise (fun left right => key right ≤ key left)
def atKey (value : Nat) (observations : List Observation) : List Observation :=
  observations.filter (fun item => key item == value)

theorem insert_perm (limit : Nat) (item : Observation) (observations : List Observation) :
    (insert limit item observations).values.Perm (item :: observations) := by
  induction observations with
  | nil => exact List.Perm.refl _
  | cons head rest ih =>
      rw [insert]
      split
      · exact List.Perm.refl _
      · exact (List.Perm.cons head ih).trans (List.Perm.swap _ _ _)

theorem sort_perm (limit : Nat) (observations : List Observation) :
    (sort limit observations).values.Perm observations := by
  induction observations with
  | nil => exact List.Perm.refl _
  | cons item rest ih => exact (insert_perm limit item (sort limit rest).values).trans (List.Perm.cons item ih)

theorem sort_length (limit : Nat) (observations : List Observation) :
    (sort limit observations).values.length = observations.length := (sort_perm limit observations).length_eq

theorem insert_ordered (limit : Nat) (item : Observation) (observations : List Observation)
    (ordered : Ordered observations) : Ordered (insert limit item observations).values := by
  induction observations with
  | nil => simp only [insert, Ordered, List.pairwise_singleton]
  | cons head rest ih =>
      obtain ⟨headBound, tailOrdered⟩ := List.pairwise_cons.mp ordered
      rw [insert]
      split
      · rename_i before
        apply List.pairwise_cons.mpr
        refine ⟨?_, ordered⟩
        intro other member
        rcases List.mem_cons.mp member with same | later
        · subst other; exact before
        · exact (headBound other later).trans before
      · rename_i after
        apply List.pairwise_cons.mpr
        refine ⟨?_, ih tailOrdered⟩
        intro other member
        have original := (insert_perm limit item rest).mem_iff.mp member
        rcases List.mem_cons.mp original with same | later
        · subst other; omega
        · exact headBound other later

theorem sort_ordered (limit : Nat) (observations : List Observation) : Ordered (sort limit observations).values := by
  induction observations with
  | nil => exact List.Pairwise.nil
  | cons item rest ih => exact insert_ordered limit item (sort limit rest).values ih

theorem insert_at_key (limit value : Nat) (item : Observation) (observations : List Observation) :
    atKey value (insert limit item observations).values =
      if key item = value then item :: atKey value observations else atKey value observations := by
  induction observations with
  | nil => by_cases same : key item = value <;> simp [atKey, insert, same]
  | cons head rest ih =>
      rw [insert]
      split
      · by_cases same : key item = value <;> simp [atKey, same]
      · rename_i after
        by_cases same : key item = value
        · have headDifferent : key head ≠ value := by omega
          simp only [atKey, List.filter_cons, beq_iff_eq, headDifferent, ite_false, same, ite_true]
          change atKey value (insert limit item rest).values = item :: atKey value rest
          simpa only [same, ite_true] using ih
        · have tailEq : atKey value (insert limit item rest).values = atKey value rest := by
            simpa only [same, ite_false] using ih
          by_cases headSame : key head = value
          · simpa only [atKey, List.filter_cons, beq_iff_eq, headSame, same, ite_true, ite_false] using congrArg (List.cons head) tailEq
          · simpa only [atKey, List.filter_cons, beq_iff_eq, headSame, same, ite_false] using tailEq

theorem sort_stable (limit value : Nat) (observations : List Observation) :
    atKey value (sort limit observations).values = atKey value observations := by
  induction observations with
  | nil => rfl
  | cons item rest ih =>
      change atKey value (insert limit item (sort limit rest).values).values = _
      rw [insert_at_key, ih]
      by_cases same : key item = value <;> simp [atKey, same]

theorem insert_comparisons (limit : Nat) (item : Observation) (observations : List Observation) :
    (insert limit item observations).comparisons ≤ observations.length := by
  induction observations with
  | nil => exact Nat.le_refl _
  | cons head rest ih => rw [insert]; split <;> dsimp only <;> simp only [List.length_cons] <;> omega

theorem sort_comparisons (limit : Nat) (observations : List Observation) :
    (sort limit observations).comparisons ≤ observations.length^2 := by
  induction observations with
  | nil => exact Nat.le_refl _
  | cons item rest ih =>
      have inserted := insert_comparisons limit item (sort limit rest).values
      rw [sort_length] at inserted
      change (sort limit rest).comparisons + (insert limit item (sort limit rest).values).comparisons ≤ _
      simp only [List.length_cons]
      nlinarith

theorem key_bits (observations : List Observation) : ∀ item ∈ observations, (key item).size ≤ keyBits observations := by
  induction observations with
  | nil => simp
  | cons head rest ih =>
      intro item member
      rcases List.mem_cons.mp member with rfl | later
      · exact Nat.le_max_left _ _
      · exact (ih item later).trans (Nat.le_max_right _ _)

theorem iterator_cost (index limit : Nat) (within : index ≤ limit) :
    charge index limit + charge index 1 + 5 ≤ administration limit := by
  have indexBits := Nat.size_le_size within
  have compared := charge_bound index limit (limit.size + 2)
    (by simp only [Int.natAbs_natCast]; omega) (by simp only [Int.natAbs_natCast]; omega)
  have increment := charge_bound index 1 (limit.size + 2)
    (by simp only [Int.natAbs_natCast]; omega) (by change 1 ≤ limit.size + 2; omega)
  unfold administration
  omega

theorem insert_complete_cost (limit bits : Nat) (item : Observation) (observations : List Observation)
    (itemBits : (key item).size ≤ bits) (bounded : ∀ item ∈ observations, (key item).size ≤ bits) :
    (insert limit item observations).work ≤ insertBudget bits limit observations.length := by
  induction observations with
  | nil => simp [insert, insertBudget]
  | cons head rest ih =>
      have compared := charge_bound (key item) (key head) bits
        (by simpa only [Int.natAbs_natCast] using itemBits)
        (by simpa only [Int.natAbs_natCast] using bounded head List.mem_cons_self)
      have later := ih (fun value member => bounded value (List.mem_cons_of_mem head member))
      rw [insert]
      split <;> dsimp only <;> unfold insertBudget unitBudget at later ⊢ <;>
        simp only [List.length_cons, Nat.add_mul, Nat.one_mul] <;> omega

theorem sort_complete_cost (limit bits : Nat) (observations : List Observation)
    (capacity : observations.length ≤ limit) (bounded : ∀ item ∈ observations, (key item).size ≤ bits) :
    (sort limit observations).work ≤ rowsBudget bits limit observations.length := by
  induction observations with
  | nil => simp [sort, rowsBudget]
  | cons item rest ih =>
      have later := ih (by simp only [List.length_cons] at capacity; omega)
        (fun item member => bounded item (List.mem_cons_of_mem _ member))
      have inserted := insert_complete_cost limit bits item (sort limit rest).values
        (bounded item List.mem_cons_self)
        (fun value member => bounded value (List.mem_cons_of_mem item ((sort_perm limit rest).mem_iff.mp member)))
      rw [sort_length] at inserted
      have monotone : insertBudget bits limit rest.length ≤ insertBudget bits limit limit := by
        unfold insertBudget
        have length : rest.length ≤ limit := by simp only [List.length_cons] at capacity; omega
        exact Nat.add_le_add_right (Nat.add_le_add (Nat.mul_le_mul_right _ length)
          (Nat.mul_le_mul_left 2 (Nat.add_le_add_right length 1))) 4
      change (sort limit rest).work + (insert limit item (sort limit rest).values).work + administration limit + 3 ≤ _
      unfold rowsBudget at later ⊢
      simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

theorem complete_cost (observations : List Observation) : (compute observations).work ≤ budget observations := by
  have sorted := sort_complete_cost observations.length (keyBits observations) observations (Nat.le_refl _) (key_bits observations)
  change (sort observations.length observations).work + 2 * observations.length + 8 ≤ _
  unfold budget
  omega

end Cryptopals.SEACrtOrderingWork
