import SchoofCurveGuardWork
import SEAEntryPrimalityWork

set_option autoImplicit false
set_option Elab.async false

/-! The original classical entry checks field size, then the actual manual
field predicate, then the signed discriminant. Rejection/entropy exhaustion
does not reach discriminant arithmetic. No Boolean implies primality. -/
namespace Cryptopals.SchoofClassicalAdmissionWork

open SchoofSchoolbookWork

inductive Failure where
  | fieldSize | primality | sampling | singular
  deriving DecidableEq

structure Report where
  accepted : Bool
  failure : Option Failure
  primalityCalls : Nat
  discriminantCalls : Nat
  work : Nat

def sizeCost (p : Nat) : Nat := charge p 5+3

def compute (csharp : Bool) (p : Nat) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) : Report :=
  if p<5 then ⟨false,some .fieldSize,0,0,sizeCost p+1⟩ else
    let checked := SEAEntryPrimalityWork.compute csharp p rounds cap tables
    let paid := sizeCost p+checked.work
    match checked.value with
    | none => ⟨false,some .sampling,1,0,paid+2⟩
    | some false => ⟨false,some .primality,1,0,paid+2⟩
    | some true =>
        let work := paid+SchoofCurveGuardWork.discriminantCost p a b+3
        if SchoofCurveGuardWork.discriminant a b % (p : Int)=0 then
          ⟨false,some .singular,1,1,work⟩
        else ⟨true,none,1,1,work⟩

def budget (height p rounds cap : Nat) : Nat :=
  SchoofCurveGuardWork.budget height height+SEAEntryPrimalityWork.budget p rounds cap+3

theorem accepted_iff (csharp : Bool) (p : Nat) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) :
    (compute csharp p a b rounds cap tables).accepted=true ↔
      SchoofCurveGuardWork.accepts p a b=true ∧
      (SEAEntryPrimalityWork.compute csharp p rounds cap tables).value=some true := by
  by_cases small : p<5
  · simp only [compute,small,ite_true,SchoofCurveGuardWork.accepts,Bool.false_eq_true,false_and]
  · cases tested : (SEAEntryPrimalityWork.compute csharp p rounds cap tables).value with
    | none => simp [compute,small,tested]
    | some value =>
        cases value with
        | false => simp [compute,small,tested]
        | true =>
            by_cases singular : SchoofCurveGuardWork.discriminant a b % (p : Int)=0 <;>
              simp [compute,small,tested,SchoofCurveGuardWork.accepts,singular]

theorem accepted_curve (csharp : Bool) (p : Nat) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables)
    (accepted : (compute csharp p a b rounds cap tables).accepted=true) :
    SchoofCurveGuardWork.accepts p a b=true :=
  ((accepted_iff csharp p a b rounds cap tables).mp accepted).1

theorem primality_calls (csharp : Bool) (p : Nat) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) :
    (compute csharp p a b rounds cap tables).primalityCalls=if p<5 then 0 else 1 := by
  unfold compute
  split
  · rfl
  · dsimp only
    split
    · rfl
    · rfl
    · split <;> rfl

theorem discriminant_calls (csharp : Bool) (p : Nat) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) :
    (compute csharp p a b rounds cap tables).discriminantCalls=
      if p<5 then 0 else
        if (SEAEntryPrimalityWork.compute csharp p rounds cap tables).value=some true then 1 else 0 := by
  unfold compute
  split
  · rfl
  · dsimp only
    split
    · simp_all
    · simp_all
    · split <;> simp_all

theorem sampling_rejected (csharp : Bool) (p : Nat) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (large : 5≤p)
    (aborted : (SEAEntryPrimalityWork.compute csharp p rounds cap tables).value=none) :
    (compute csharp p a b rounds cap tables).accepted=false ∧
      (compute csharp p a b rounds cap tables).failure=some .sampling ∧
      (compute csharp p a b rounds cap tables).discriminantCalls=0 := by
  simp only [compute,show ¬p<5 by omega,ite_false,aborted,and_self]

theorem complete_cost (csharp : Bool) (p height : Nat) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (within : p<2^height)
    (aBound : a.natAbs.size≤height) (bBound : b.natAbs.size≤height)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3)) :
    (compute csharp p a b rounds cap tables).work≤budget height p rounds cap := by
  have guard := SchoofCurveGuardWork.cost_bound p height height within a b aBound bBound
  have checked := SEAEntryPrimalityWork.complete_cost csharp p rounds cap tables wordWidth
  unfold compute
  split
  · dsimp only
    simp only [SchoofCurveGuardWork.cost,show p<5 by assumption,ite_true,Nat.add_zero] at guard
    unfold sizeCost budget at *
    omega
  · rename_i large
    simp only [SchoofCurveGuardWork.cost,large,ite_false] at guard
    dsimp only
    split
    · dsimp only; unfold sizeCost budget at *; omega
    · dsimp only; unfold sizeCost budget at *; omega
    · split <;> dsimp only <;> unfold sizeCost budget at * <;> omega

end Cryptopals.SchoofClassicalAdmissionWork
