import SchoofCrtStepWork

set_option autoImplicit false
set_option Elab.async false

/-! The complete parent attempt explicitly defers small characteristics.
Python eagerly computes max(7,ell); C# short-circuits its two comparisons.
Both guards derive the strict characteristic domain used by the kernel's
coefficient/ODE construction, including every local precision denominator.
This module is the first arithmetic prelude for parent gate 3e. -/
namespace Cryptopals.SEAElkiesParentBoundaryWork

open SchoofCrtStepWork

structure Report where
  accepted : Bool
  work : Nat

def compute (csharp : Bool) (p ell : Nat) : Report :=
  if csharp then
    if p ≤ 7 then ⟨false,charge p 7+2⟩
    else ⟨decide (ell < p),charge p 7+charge p ell+5⟩
  else ⟨decide (max 7 ell < p),charge 7 ell+charge p (max 7 ell : Nat)+6⟩

def bits (p ell : Nat) : Nat := p.size+ell.size+4
def budget (p ell : Nat) : Nat := 4*(2*bits p ell+1)^2+6

theorem accepted_iff (csharp : Bool) (p ell : Nat) :
    (compute csharp p ell).accepted=true ↔ 7 < p ∧ ell < p := by
  cases csharp
  · simp only [compute,Bool.false_eq_true,ite_false,decide_eq_true_eq,max_lt_iff]
  · unfold compute
    simp only [ite_true]
    split_ifs <;> simp_all

theorem host_value_agreement (p ell : Nat) :
    (compute false p ell).accepted=(compute true p ell).accepted := by
  apply Bool.eq_iff_iff.mpr
  rw [accepted_iff,accepted_iff]

theorem csharp_small_characteristic_prefix (p ell : Nat) (small : p ≤ 7) :
    compute true p ell=⟨false,charge p 7+2⟩ := by
  simp only [compute,ite_true,ite_eq_left small]

theorem python_eager_max (p ell : Nat) :
    (compute false p ell).work=charge 7 ell+charge p (max 7 ell : Nat)+6 := rfl

theorem complete_cost (csharp : Bool) (p ell : Nat) :
    (compute csharp p ell).work ≤ budget p ell := by
  have pb : (p : Int).natAbs.size ≤ bits p ell := by simp only [Int.natAbs_natCast]; unfold bits; omega
  have lb : (ell : Int).natAbs.size ≤ bits p ell := by simp only [Int.natAbs_natCast]; unfold bits; omega
  have seven : (7 : Int).natAbs.size ≤ bits p ell := by change 3 ≤ bits p ell; unfold bits; omega
  have largest : ((max 7 ell : Nat) : Int).natAbs.size ≤ bits p ell := by
    simp only [Int.natAbs_natCast]
    by_cases level : 7 ≤ ell
    · rw [max_eq_right level]; unfold bits; omega
    · rw [max_eq_left (by omega : ell ≤ 7)]
      change 3 ≤ bits p ell
      unfold bits
      omega
  have first := charge_bound p 7 (bits p ell) pb seven
  have second := charge_bound p ell (bits p ell) pb lb
  have maximum := charge_bound 7 ell (bits p ell) seven lb
  have comparison := charge_bound p (max 7 ell : Nat) (bits p ell) pb largest
  cases csharp <;> unfold compute <;> simp only [Bool.false_eq_true,ite_false,ite_true]
  · unfold budget; omega
  · split_ifs <;> dsimp only <;> unfold budget <;> omega

theorem kernel_characteristic_domain (csharp : Bool) (p ell : Nat)
    (accepted : (compute csharp p ell).accepted=true) : ell < p :=
  ((accepted_iff csharp p ell).mp accepted).2

theorem local_precision_domain (csharp : Bool) (p ell : Nat)
    (accepted : (compute csharp p ell).accepted=true) : max 7 ell < p :=
  max_lt_iff.mpr ((accepted_iff csharp p ell).mp accepted)

theorem local_denominator_nonzero (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (accepted : (compute csharp p ell).accepted=true) (index : Nat)
    (positive : 0 < index) (within : index ≤ max 7 ell) : (index : ZMod p)≠0 := by
  intro zero
  have divides := (ZMod.natCast_eq_zero_iff index p).mp zero
  have lower := Nat.le_of_dvd positive divides
  have upper := local_precision_domain csharp p ell accepted
  omega

theorem local_factor_products_nonzero (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (accepted : (compute csharp p ell).accepted=true) (indices : List Nat)
    (within : ∀ index ∈ indices, 0 < index ∧ index ≤ max 7 ell) : (indices.prod : ZMod p)≠0 := by
  induction indices with
  | nil => simp
  | cons head tail ih =>
      rw [List.prod_cons,Nat.cast_mul]
      have first := within head List.mem_cons_self
      exact mul_ne_zero (local_denominator_nonzero csharp p ell accepted head first.1 first.2)
        (ih (fun index member => within index (List.mem_cons_of_mem head member)))

end Cryptopals.SEAElkiesParentBoundaryWork
