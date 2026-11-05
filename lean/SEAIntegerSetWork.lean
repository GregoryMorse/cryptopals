import SEACrtOrderingWork

set_option autoImplicit false
set_option Elab.async false

/-! Literal integer membership and stable candidate-set insertion. No
modular normalization or hash distribution is part of this algorithm. -/
namespace Cryptopals.SEAIntegerSetWork

open SchoofCrtStepWork

structure Membership where
  found : Bool
  work : Nat

def member (value : Int) : List Int → Membership
  | [] => ⟨false, 1⟩
  | head :: rest =>
      if head = value then ⟨true, charge head value + 3⟩ else
        let later := member value rest
        ⟨later.found, charge head value + later.work + 3⟩

theorem member_found (value : Int) (values : List Int) : (member value values).found = true ↔ value ∈ values := by
  induction values with
  | nil => simp [member]
  | cons head rest ih =>
      by_cases hit : head = value
      · subst head
        simp [member]
      · simp only [member, hit, ite_false]
        rw [ih]
        constructor
        · exact List.mem_cons_of_mem head
        · intro membership
          rcases List.mem_cons.mp membership with equal | tail
          · exact False.elim (hit equal.symm)
          · exact tail

def memberBudget (bits count : Nat) : Nat := count * ((2 * bits + 1)^2 + 3) + 1

theorem member_complete_cost (value : Int) (values : List Int) (bits : Nat)
    (valueBits : value.natAbs.size ≤ bits) (widths : ∀ previous ∈ values, previous.natAbs.size ≤ bits) :
    (member value values).work ≤ memberBudget bits values.length := by
  induction values with
  | nil => simp [member, memberBudget]
  | cons head rest ih =>
      have compared := charge_bound head value bits (widths head List.mem_cons_self) valueBits
      have later := ih (fun previous membership => widths previous (List.mem_cons_of_mem _ membership))
      rw [member]
      split <;> dsimp only <;> simp only [memberBudget, List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢ <;> omega

structure Report where
  values : List Int
  work : Nat

def insert (value : Int) (values : List Int) : Report :=
  let checked := member value values
  if checked.found then ⟨values, checked.work + 3⟩ else
    ⟨values ++ [value], checked.work + values.length + 4⟩

theorem insert_value (value : Int) (values : List Int) :
    (insert value values).values = if value ∈ values then values else values ++ [value] := by
  by_cases present : value ∈ values
  · have found := (member_found value values).mpr present
    simp only [insert, found, ite_true, present]
  · have missing : (member value values).found = false :=
      Bool.eq_false_iff.mpr (fun found => present ((member_found value values).mp found))
    simp only [insert, missing, Bool.false_eq_true, ite_false, present]

theorem insert_membership (value query : Int) (values : List Int) :
    query ∈ (insert value values).values ↔ query ∈ values ∨ query = value := by
  rw [insert_value]
  by_cases present : value ∈ values <;> simp_all

theorem insert_length (value : Int) (values : List Int) : (insert value values).values.length ≤ values.length + 1 := by
  rw [insert_value]
  split <;> simp

theorem insert_nodup (value : Int) (values : List Int) (unique : values.Nodup) : (insert value values).values.Nodup := by
  rw [insert_value]
  split
  · exact unique
  · rename_i absent
    rw [List.nodup_append]
    refine ⟨unique, by simp, ?_⟩
    intro previous membership final finalMember equal
    have finalValue := List.mem_singleton.mp finalMember
    exact absent ((equal.trans finalValue) ▸ membership)

theorem insert_widths (value : Int) (values : List Int) (bits : Nat) (valueBits : value.natAbs.size ≤ bits)
    (widths : ∀ previous ∈ values, previous.natAbs.size ≤ bits) :
    ∀ previous ∈ (insert value values).values, previous.natAbs.size ≤ bits := by
  intro previous membership
  rcases (insert_membership value previous values).mp membership with old | fresh
  · exact widths previous old
  · subst previous; exact valueBits

def insertBudget (bits capacity : Nat) : Nat := memberBudget bits capacity + capacity + 4

theorem insert_complete_cost (value : Int) (values : List Int) (bits capacity : Nat)
    (valueBits : value.natAbs.size ≤ bits) (widths : ∀ previous ∈ values, previous.natAbs.size ≤ bits)
    (fits : values.length ≤ capacity) : (insert value values).work ≤ insertBudget bits capacity := by
  have checked := member_complete_cost value values bits valueBits widths
  have room := Nat.mul_le_mul_right ((2 * bits + 1)^2 + 3) fits
  unfold insert
  dsimp only
  split <;> dsimp only [insertBudget, memberBudget] at checked ⊢ <;> omega

end Cryptopals.SEAIntegerSetWork
