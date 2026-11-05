import SEAAtkinCandidateTraversalMeaning
import SEAAtkinCandidateHeaderWork
import SEAAtkinCandidateEulerDomain

set_option autoImplicit false
set_option Elab.async false

/-! Complete public candidate routine. The raw signed determinant is
validated before its separately executed normalization. The order is
factored exactly once, every trace is traversed, and the output is copied
once. None represents the source argument exception. The public cost
theorem needs no supplied prime certificate, accepted order, factorization
or successful candidate; these are derived only in the reached branch. -/
namespace Cryptopals.SEAAtkinCandidatePublicWork

open SchoofCrtStepWork SEAFieldScalarWork

structure ReadyReport where
  values : List Nat
  work : Nat

def terminalCost (ell : Nat) : Nat := charge (ell : Int) (ell : Int)+charge (ell : Int) 0+8

def ready (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) : ReadyReport :=
  let reduced := normalize host ell determinant
  let factors := SEAAtkinDivisorPrograms.compute host order
  let result := SEAAtkinCandidateTraversalWork.scan host ell reduced order factors.factors (List.range ell)
  ⟨result.values,normalizeCost host ell determinant+factors.work+result.work+
    SEAAtkinDivisorPrograms.copyCost result.values+terminalCost ell+10⟩

def readyBudget (ell : Nat) (determinant : Int) (order : Nat) : Nat :=
  normalizeBudget ell determinant.natAbs.size+SEAAtkinDivisorWork.budget order+
  ell*SEAAtkinCandidateTraversalWork.unitBudget ell order+
  ell*((2*ell.size+1)^2+2)+2*(2*ell.size+1)^2+24

structure Report where
  values : Option (List Nat)
  work : Nat

def compute (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) : Report :=
  let header := SEAAtkinCandidateHeaderWork.compute host ell determinant order
  if header.accepted then
    let result := ready host ell determinant order
    ⟨some result.values,header.work+result.work+4⟩
  else ⟨none,header.work+2⟩

def budget (ell : Nat) (determinant : Int) (order : Nat) : Nat :=
  SEAAtkinCandidateHeaderWork.budget ell order determinant+readyBudget ell determinant order+6

attribute [local irreducible] SEAAtkinCandidateHeaderWork.compute SEAAtkinCandidateHeaderWork.budget
  SEAAtkinDivisorPrograms.compute SEAAtkinDivisorWork.budget SEAAtkinCandidateTraversalWork.scan
  SEAAtkinCandidateTraversalWork.unitBudget

theorem ready_values (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) :
    (ready host ell determinant order).values=
      (SEAAtkinCandidateTraversalMeaning.compute host ell (normalize host ell determinant) order).values := rfl

theorem terminal_cost (ell : Nat) : terminalCost ell≤2*(2*ell.size+1)^2+8 := by
  have cell : (ell : Int).natAbs.size≤ell.size := by simp
  have first := charge_bound (ell : Int) (ell : Int) ell.size cell cell
  have second := charge_bound (ell : Int) 0 ell.size cell (by simp)
  unfold terminalCost
  omega

theorem ready_cost (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell)
    (determinant : Int) (order : Nat) : (ready host ell determinant order).work≤readyBudget ell determinant order := by
  let reduced := normalize host ell determinant
  let factors := SEAAtkinDivisorPrograms.compute host order
  let result := SEAAtkinCandidateTraversalMeaning.compute host ell reduced order
  have canonical : 0≤reduced ∧ reduced<ell := normalize_canonical host ell (by omega) determinant
  have normalized := normalize_complete_cost host ell determinant.natAbs.size (by omega) determinant (Nat.le_refl _)
  have factored : factors.work≤SEAAtkinDivisorWork.budget order := SEAAtkinDivisorWork.complete_cost host order
  have traversed : result.work≤ell*SEAAtkinCandidateTraversalWork.unitBudget ell order+1 :=
    SEAAtkinCandidateTraversalMeaning.complete_cost host ell large reduced canonical order
  have copied := SEAAtkinDivisorWork.copy_cost result.values ell.size
    (fun value member => Nat.size_le_size (SEAAtkinCandidateTraversalMeaning.range_bound host ell reduced order value member).le)
  have length : result.values.length≤ell := SEAAtkinCandidateTraversalMeaning.length_bound host ell reduced order
  have scaled := Nat.mul_le_mul_right ((2*ell.size+1)^2+2) length
  change SEAAtkinDivisorPrograms.copyCost result.values≤result.values.length*((2*ell.size+1)^2+2)+3 at copied
  have terminal := terminal_cost ell
  change normalizeCost host ell determinant+factors.work+result.work+SEAAtkinDivisorPrograms.copyCost result.values+terminalCost ell+10≤_
  unfold readyBudget
  omega

theorem complete_cost (host : Bool) (ell : Nat) (determinant : Int) (order : Nat) :
    (compute host ell determinant order).work≤budget ell determinant order := by
  let header := SEAAtkinCandidateHeaderWork.compute host ell determinant order
  have headerCost : header.work≤SEAAtkinCandidateHeaderWork.budget ell order determinant :=
    SEAAtkinCandidateHeaderWork.complete_cost host ell determinant order
  unfold compute
  change (if header.accepted then
    ⟨some (ready host ell determinant order).values,header.work+(ready host ell determinant order).work+4⟩
    else ⟨none,header.work+2⟩ : Report).work≤_
  split
  · rename_i accepted
    have valid := (SEAAtkinCandidateHeaderWork.accepted_iff host ell determinant order).mp accepted
    let prime : Fact (Nat.Prime ell) := ⟨valid.2.1⟩
    have large : 2<ell := by have minimum := valid.1; omega
    have all := ready_cost host ell large determinant order
    dsimp only
    unfold budget
    omega
  · dsimp only
    unfold budget
    omega

end Cryptopals.SEAAtkinCandidatePublicWork
