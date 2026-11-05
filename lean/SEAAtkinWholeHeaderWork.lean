import SEAElkiesParentSpecialJWork

set_option autoImplicit false
set_option Elab.async false

/-! The independently executed all-roots entry. C# normalizes j before
the boundary; Python normalizes it only after that boundary passes. The
max boundary is reached here, after generation and the first degree scan,
and is not inserted into the parent prelude. -/
namespace Cryptopals.SEAAtkinWholeHeaderWork

open SchoofCrtStepWork SEAFieldScalarWork

structure Report where
  accepted : Bool
  work : Nat

def boundaryCost (p ell : Nat) : Nat := charge (ell : Int) 7+charge (p : Int) ((max 7 ell : Nat) : Int)+8
def boundaryBudget (p ell : Nat) : Nat := 2*(2*(p.size+ell.size+4)+1)^2+8

def compute (host : Bool) (p ell : Nat) (j : Int) : Report :=
  if host then
    let reduced := normalize host p j
    let before := normalizeCost host p j+boundaryCost p ell+3
    if max 7 ell<p then
      let special := SEAElkiesParentSpecialJWork.compute host p reduced
      ⟨special.accepted,before+special.work+3⟩
    else ⟨false,before+1⟩
  else
    if max 7 ell<p then
      let reduced := normalize host p j
      let special := SEAElkiesParentSpecialJWork.compute host p reduced
      ⟨special.accepted,boundaryCost p ell+normalizeCost host p j+special.work+6⟩
    else ⟨false,boundaryCost p ell+2⟩

def budget (p ell inputBits : Nat) : Nat := boundaryBudget p ell+normalizeBudget p inputBits+
  SEAElkiesParentSpecialJWork.budget p p.size+6

attribute [local irreducible] SEAElkiesParentSpecialJWork.compute SEAElkiesParentSpecialJWork.budget

theorem boundary_cost (p ell : Nat) : boundaryCost p ell≤boundaryBudget p ell := by
  let h := p.size+ell.size+4
  have hp : (p : Int).natAbs.size≤h := by simp only [Int.natAbs_natCast]; unfold h; omega
  have he : (ell : Int).natAbs.size≤h := by simp only [Int.natAbs_natCast]; unfold h; omega
  have seven : (7 : Int).natAbs.size≤h := by change 3≤h; unfold h; omega
  have maximum : ((max 7 ell : Nat) : Int).natAbs.size≤h := by
    simp only [Int.natAbs_natCast]
    by_cases small : ell≤7
    · rw [max_eq_left small]; change 3≤h; unfold h; omega
    · rw [max_eq_right (by omega : 7≤ell)]
      unfold h
      omega
  have first := charge_bound (ell : Int) 7 h he seven
  have second := charge_bound (p : Int) ((max 7 ell : Nat) : Int) h hp maximum
  unfold boundaryCost boundaryBudget
  change _≤2*(2*h+1)^2+8
  omega

theorem accepted_iff (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (j : Int) :
    (compute host p ell j).accepted=true ↔ max 7 ell<p ∧ (j : ZMod p)≠0 ∧ (j : ZMod p)≠1728 := by
  have positive := (Fact.out : Nat.Prime p).pos
  have special := SEAElkiesParentSpecialJWork.accepted_field_iff host p (normalize host p j)
    (normalize_canonical host p positive j)
  rw [normalize_field host p positive] at special
  cases host <;> unfold compute <;> simp only [Bool.false_eq_true,ite_false,ite_true] <;>
    split_ifs <;> simp_all

theorem complete_cost (host : Bool) (p ell inputBits : Nat) [Fact (Nat.Prime p)] (j : Int)
    (bounded : j.natAbs.size ≤ inputBits) : (compute host p ell j).work≤budget p ell inputBits := by
  have boundary := boundary_cost p ell
  have positive := (Fact.out : Nat.Prime p).pos
  have normalized := normalize_complete_cost host p inputBits positive j bounded
  have special := SEAElkiesParentSpecialJWork.complete_cost host p p.size positive (normalize host p j)
    (normalize_bits host p positive j)
  cases host <;> unfold compute <;> simp only [Bool.false_eq_true,ite_false,ite_true] <;>
    split_ifs <;> dsimp only <;> unfold budget <;> omega

theorem accepted_boundaries (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (j : Int)
    (accepted : (compute host p ell j).accepted=true) : 7<p ∧ ell<p := by
  have valid := (accepted_iff host p ell j).mp accepted
  exact ⟨(Nat.le_max_left 7 ell).trans_lt valid.1,(Nat.le_max_right 7 ell).trans_lt valid.1⟩

theorem host_agreement (p ell : Nat) [Fact (Nat.Prime p)] (j : Int) :
    (compute false p ell j).accepted=(compute true p ell j).accepted := by
  apply Bool.eq_iff_iff.mpr
  rw [accepted_iff,accepted_iff]

end Cryptopals.SEAAtkinWholeHeaderWork
