import SchoofCrtStepWork
import Mathlib.Data.List.Nodup

set_option autoImplicit false

/-! Stable first-occurrence semantics of the source certifier's distinct-key
pass. The comparison-based manual route has an explicit worst-case price;
it requires no distribution or collision assumption about a hash function.
The result is exactly List.eraseDups, including its first-occurrence order. -/
namespace Cryptopals.SEAObservationDedupWork

open SchoofCrtStepWork

structure LookupReport where
  found : Bool
  work : Nat

def lookup (value : Int) : List Int → LookupReport
  | [] => ⟨false, 1⟩
  | old :: rest =>
      if value == old then ⟨true, charge value old + 4⟩ else
        let tail := lookup value rest
        ⟨tail.found, charge value old + tail.work + 3⟩

theorem lookup_found (value : Int) (seen : List Int) :
    (lookup value seen).found = seen.any (fun old => value == old) := by
  induction seen with
  | nil => rfl
  | cons old rest ih =>
      cases hit : value == old <;> simp [lookup, hit, ih]

theorem lookup_iff_mem (value : Int) (seen : List Int) :
    (lookup value seen).found = true ↔ value ∈ seen := by
  rw [lookup_found, List.any_beq, List.contains_iff_mem]

def comparisonBudget (bits : Nat) : Nat := (2 * bits + 1)^2 + 3

theorem lookup_complete_cost (bits : Nat) (value : Int) (seen : List Int)
    (hv : value.natAbs.size ≤ bits) (bounded : ∀ old ∈ seen, old.natAbs.size ≤ bits) :
    (lookup value seen).work ≤ seen.length * comparisonBudget bits + 1 := by
  induction seen with
  | nil => simp [lookup]
  | cons old rest ih =>
      have first := charge_bound value old bits hv (bounded old (by simp))
      have tail := ih (fun x hx => bounded x (by simp [hx]))
      simp only [lookup, List.length_cons, Nat.add_mul, Nat.one_mul]
      unfold comparisonBudget at tail ⊢
      split <;> dsimp only <;> omega

structure Report where
  values : List Int
  work : Nat

def loop : List Int → List Int → Report
  | [], seen => ⟨seen.reverse, seen.length + 1⟩
  | value :: rest, seen =>
      let check := lookup value seen
      let later := if check.found then loop rest seen else loop rest (value :: seen)
      ⟨later.values, check.work + later.work + 2⟩

def compute (values : List Int) : Report := loop values []

theorem loop_result (values seen : List Int) :
    (loop values seen).values = List.eraseDupsBy.loop (· == ·) values seen := by
  induction values generalizing seen with
  | nil => rfl
  | cons value rest ih =>
      cases hit : (lookup value seen).found <;>
        simp only [loop, Bool.false_eq_true, ite_false, ite_true,
          List.eraseDupsBy.loop, ← lookup_found, hit, ih]

theorem compute_result (values : List Int) :
    (compute values).values = values.eraseDups :=
  loop_result values []

theorem compute_mem (values : List Int) (value : Int) :
    value ∈ (compute values).values ↔ value ∈ values := by
  rw [compute_result, List.mem_eraseDups]

theorem loop_nodup (values seen : List Int) (distinct : seen.Nodup) :
    (loop values seen).values.Nodup := by
  induction values generalizing seen with
  | nil => simpa only [loop, List.nodup_reverse] using distinct
  | cons value rest ih =>
      cases hit : (lookup value seen).found
      · have absent : value ∉ seen := by
          intro member
          have yes := (lookup_iff_mem value seen).mpr member
          rw [hit] at yes
          contradiction
        simpa only [loop, hit, Bool.false_eq_true, ite_false] using
          ih (value :: seen) (List.nodup_cons.mpr ⟨absent, distinct⟩)
      · simpa only [loop, hit, ite_true] using ih seen distinct

theorem compute_nodup (values : List Int) : (compute values).values.Nodup :=
  loop_nodup values [] (by simp)

theorem loop_length (values seen : List Int) :
    (loop values seen).values.length ≤ values.length + seen.length := by
  induction values generalizing seen with
  | nil => simp [loop]
  | cons value rest ih =>
      have old := ih seen
      have inserted := ih (value :: seen)
      cases hit : (lookup value seen).found <;>
        simp only [loop, hit, Bool.false_eq_true, ite_false, ite_true, List.length_cons] at * <;>
        omega

theorem compute_length (values : List Int) :
    (compute values).values.length ≤ values.length := by
  simpa only [compute, List.length_nil, Nat.add_zero] using loop_length values []

def rowBudget (bits limit : Nat) : Nat := limit * comparisonBudget bits + 3

def loopBudget (bits limit count : Nat) : Nat :=
  count * rowBudget bits limit + limit + 1

def budget (bits count : Nat) : Nat := loopBudget bits count count

theorem loop_complete_cost (bits limit : Nat) (values seen : List Int)
    (bounded : ∀ value ∈ values, value.natAbs.size ≤ bits)
    (oldBounded : ∀ old ∈ seen, old.natAbs.size ≤ bits)
    (capacity : values.length + seen.length ≤ limit) :
    (loop values seen).work ≤ loopBudget bits limit values.length := by
  induction values generalizing seen with
  | nil => simp only [loop, loopBudget, List.length_nil, Nat.zero_mul]; omega
  | cons value rest ih =>
      have hv := bounded value (by simp)
      have restBounded : ∀ x ∈ rest, x.natAbs.size ≤ bits :=
        fun x hx => bounded x (by simp [hx])
      have checked := lookup_complete_cost bits value seen hv oldBounded
      have seenFits : seen.length ≤ limit := by simp only [List.length_cons] at capacity; omega
      have comparisons := Nat.mul_le_mul_right (comparisonBudget bits) seenFits
      have row : (lookup value seen).work + 2 ≤ rowBudget bits limit := by
        unfold rowBudget
        omega
      have old := ih seen restBounded oldBounded (by
        simp only [List.length_cons] at capacity
        omega)
      have inserted := ih (value :: seen) restBounded (by
        intro x hx
        rcases List.mem_cons.mp hx with rfl | hx
        · exact hv
        · exact oldBounded x hx) (by
          simpa only [List.length_cons, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using capacity)
      unfold loopBudget at old inserted ⊢
      simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
      cases hit : (lookup value seen).found <;>
        simp only [loop, hit, Bool.false_eq_true, ite_false, ite_true] <;> omega

theorem complete_cost (bits : Nat) (values : List Int)
    (bounded : ∀ value ∈ values, value.natAbs.size ≤ bits) :
    (compute values).work ≤ budget bits values.length :=
  loop_complete_cost bits values.length values [] bounded (by simp) (by simp)

end Cryptopals.SEAObservationDedupWork
