import SEAGroupPointKeyWork

set_option autoImplicit false
set_option Elab.async false

/-! The explicit ordered-binding bucket route in both hosts. Every
representative is retained in insertion order. Prices cover all visited
full-point comparisons and copies, without a hash-distribution premise. -/
namespace Cryptopals.SEAPointBucketWork

open AffinePointArithmetic SEAGroupArithmeticWork

structure Bucket (Key : Type*) where
  key : Key
  values : List Int

def entries {Key : Type*} : List (Bucket Key) → Nat
  | [] => 0
  | head :: rest => head.values.length + entries rest

def lookup {Key : Type*} [DecidableEq Key] (query : Key) : List (Bucket Key) → List Int
  | [] => []
  | head :: rest => if head.key = query then head.values else lookup query rest

def insert (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (key : (curve a b).Point) (value : Int) :
    List (Bucket (curve a b).Point) → Report (List (Bucket (curve a b).Point))
  | [] => ⟨[⟨key, [value]⟩], 1⟩
  | head :: rest =>
      let compared := SEAGroupPointKeyWork.comparisonCost p head.key key
      if head.key = key then ⟨⟨head.key, head.values ++ [value]⟩ :: rest,
        compared + head.values.length + 4⟩ else
        let later := insert p key value rest
        ⟨head :: later.value, compared + later.work + 3⟩

theorem entries_insert (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (key : (curve a b).Point) (value : Int)
    (table : List (Bucket (curve a b).Point)) : entries (insert p key value table).value = entries table + 1 := by
  induction table with
  | nil => rfl
  | cons head rest ih =>
      rw [insert]
      dsimp only
      split
      · simp only [entries, List.length_append, List.length_cons, List.length_nil]; omega
      · dsimp only [entries]; rw [ih]; omega

theorem length_insert (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (key : (curve a b).Point) (value : Int)
    (table : List (Bucket (curve a b).Point)) : (insert p key value table).value.length ≤ table.length + 1 := by
  induction table with
  | nil => exact Nat.le_refl _
  | cons head rest ih =>
      rw [insert]
      dsimp only
      split <;> dsimp only <;> simp only [List.length_cons] <;> omega

theorem lookup_insert (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (key query : (curve a b).Point) (value : Int)
    (table : List (Bucket (curve a b).Point)) :
    lookup query (insert p key value table).value = if query = key then lookup query table ++ [value] else lookup query table := by
  induction table with
  | nil => simp [insert, lookup, eq_comm]
  | cons head rest ih =>
      by_cases hit : head.key = key <;> by_cases found : head.key = query <;>
        simp_all [insert, lookup, eq_comm]

theorem keys_insert (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (key query : (curve a b).Point) (value : Int)
    (table : List (Bucket (curve a b).Point)) :
    query ∈ ((insert p key value table).value.map Bucket.key) ↔ query = key ∨ query ∈ table.map Bucket.key := by
  induction table with
  | nil => simp [insert]
  | cons head rest ih =>
      by_cases hit : head.key = key <;> simp_all [insert, List.mem_cons, or_left_comm]

theorem keys_nodup (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (key : (curve a b).Point) (value : Int)
    (table : List (Bucket (curve a b).Point)) (unique : (table.map Bucket.key).Nodup) :
    ((insert p key value table).value.map Bucket.key).Nodup := by
  induction table with
  | nil => simp [insert]
  | cons head rest ih =>
      obtain ⟨absent, tail⟩ := List.nodup_cons.mp unique
      by_cases hit : head.key = key
      · simpa only [insert, hit, ite_true, List.map_cons] using List.nodup_cons.mpr ⟨absent, tail⟩
      · simp only [insert, hit, ite_false, List.map_cons]
        apply List.nodup_cons.mpr
        exact ⟨by rw [keys_insert]; exact not_or.mpr ⟨hit, absent⟩, ih tail⟩

theorem lookup_length {Key : Type*} [DecidableEq Key] (query : Key) (table : List (Bucket Key)) :
    (lookup query table).length ≤ entries table := by
  induction table with
  | nil => exact Nat.le_refl _
  | cons head rest ih =>
      unfold lookup
      split
      · change head.values.length ≤ head.values.length + entries rest; omega
      · change (lookup query rest).length ≤ head.values.length + entries rest; omega

def insertBudget (p limit : Nat) : Nat := limit * (SEAGroupPointKeyWork.comparisonBudget p + 3) + limit + 5

theorem insert_complete_cost (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (key : (curve a b).Point) (value : Int)
    (table : List (Bucket (curve a b).Point)) :
    (insert p key value table).work ≤ table.length * (SEAGroupPointKeyWork.comparisonBudget p + 3) + entries table + 5 := by
  induction table with
  | nil => simp [insert, entries]
  | cons head rest ih =>
      have compared := SEAGroupPointKeyWork.comparison_complete_cost p head.key key
      rw [insert]
      dsimp only
      split
      · dsimp only [entries]
        simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
        omega
      · dsimp only [entries]
        simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
        omega

theorem bounded_insert_cost (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (key : (curve a b).Point) (value : Int)
    (table : List (Bucket (curve a b).Point)) (limit : Nat) (keysBound : table.length ≤ limit) (valuesBound : entries table ≤ limit) :
    (insert p key value table).work ≤ insertBudget p limit := by
  have actual := insert_complete_cost p key value table
  have keys := Nat.mul_le_mul_right (SEAGroupPointKeyWork.comparisonBudget p + 3) keysBound
  unfold insertBudget
  omega

def find (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (query : (curve a b).Point) :
    List (Bucket (curve a b).Point) → Report (List Int)
  | [] => ⟨[], 1⟩
  | head :: rest =>
      let compared := SEAGroupPointKeyWork.comparisonCost p head.key query
      if head.key = query then ⟨head.values, compared + 3⟩ else
        let later := find p query rest
        ⟨later.value, compared + later.work + 3⟩

theorem find_erasure (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (query : (curve a b).Point)
    (table : List (Bucket (curve a b).Point)) : (find p query table).value = lookup query table := by
  induction table with
  | nil => rfl
  | cons head rest ih =>
      unfold find lookup
      dsimp only
      split
      · rfl
      · exact ih

theorem find_complete_cost (p : Nat) [Fact (Nat.Prime p)] {a b : ZMod p} (query : (curve a b).Point)
    (table : List (Bucket (curve a b).Point)) :
    (find p query table).work ≤ table.length * (SEAGroupPointKeyWork.comparisonBudget p + 3) + 1 := by
  induction table with
  | nil => simp [find]
  | cons head rest ih =>
      have compared := SEAGroupPointKeyWork.comparison_complete_cost p head.key query
      rw [find]
      dsimp only
      split <;> dsimp only <;> simp only [List.length_cons, Nat.add_mul, Nat.one_mul] <;> omega

end Cryptopals.SEAPointBucketWork
