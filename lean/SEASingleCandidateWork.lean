import SEAAdditionalPointWork
import SEAControllerResolve59

set_option autoImplicit false
set_option Elab.async false

/-! The caller's count-one guard followed by manual first-element
selection. No unguarded Single call or arbitrary chosen candidate is used. -/
namespace Cryptopals.SEASingleCandidateWork

open SchoofCrtStepWork

structure Report where
  result : Option Int
  work : Nat

def compute (values : List Int) : Report :=
  let guard := charge values.length 1+3
  if values.length=1 then
    match values with
    | [] => ⟨none, guard+1⟩
    | value :: _ => ⟨some value, guard+value.natAbs.size+3⟩
  else ⟨none, guard+1⟩

theorem computed_value (values : List Int) : (compute values).result = if values.length=1 then values.head? else none := by
  by_cases one : values.length=1
  · simp only [compute, one, ite_true]
    cases values <;> rfl
  · simp only [compute, one, ite_false]

theorem one_shape (values : List Int) (one : values.length=1) : ∃ value, values=[value] := by
  cases values with
  | nil => cases one
  | cons value rest =>
      cases rest with
      | nil => exact ⟨value, rfl⟩
      | cons next tail => simp at one

theorem some_iff (values : List Int) (selected : Int) : (compute values).result=some selected ↔ values=[selected] := by
  cases values with
  | nil => simp [compute]
  | cons value rest =>
      cases rest with
      | nil => simp [compute, eq_comm]
      | cons next tail => simp [compute]

theorem none_iff (values : List Int) : (compute values).result=none ↔ values.length≠1 := by
  by_cases one : values.length=1
  · obtain ⟨value, same⟩ := one_shape values one
    subst values
    simp [compute]
  · simp [computed_value, one]

theorem guarded_selection (values : List Int) (one : values.length=1) :
    ∃ selected, values=[selected] ∧ (compute values).result=some selected := by
  obtain ⟨selected, same⟩ := one_shape values one
  exact ⟨selected, same, (some_iff values selected).mpr same⟩

theorem retained_selection (values : List Int) (actual selected : Int) (member : actual ∈ values)
    (returned : (compute values).result=some selected) : selected=actual := by
  rw [(some_iff values selected).mp returned] at member
  exact (List.mem_singleton.mp member).symm

def budget (bits capacity : Nat) : Nat := (2*(capacity.size+bits+2)+1)^2+bits+6

theorem complete_cost (values : List Int) (bits capacity : Nat) (fits : values.length ≤ capacity)
    (widths : ∀ value ∈ values, value.natAbs.size ≤ bits) : (compute values).work ≤ budget bits capacity := by
  let wide := capacity.size+bits+2
  have countBits : (values.length : Int).natAbs.size ≤ wide := by
    simp only [Int.natAbs_natCast]
    have := Nat.size_le_size fits
    dsimp only [wide]
    omega
  have oneBits : (1 : Int).natAbs.size ≤ wide := by change 1 ≤ wide; dsimp only [wide]; omega
  have guarded := charge_bound (values.length : Int) 1 wide countBits oneBits
  unfold compute
  dsimp only
  split
  · cases values with
    | nil => dsimp only [budget]; dsimp only [wide] at guarded; omega
    | cons value rest =>
        have width := widths value List.mem_cons_self
        dsimp only [budget]
        dsimp only [wide] at guarded
        omega
  · dsimp only [budget]
    dsimp only [wide] at guarded
    omega

theorem finset_agreement (values : List Int) (unique : values.Nodup) :
    (compute values).result = SEAControllerResolve59.unique values.toFinset := by
  classical
  by_cases one : values.length=1
  · obtain ⟨value, same⟩ := one_shape values one
    subst values
    simp [compute, SEAControllerResolve59.unique]
  · have card : values.toFinset.card≠1 := by
      rw [List.toFinset_card_of_nodup unique]
      exact one
    simp [computed_value, one, SEAControllerResolve59.unique, card]

end Cryptopals.SEASingleCandidateWork
