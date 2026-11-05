import SEAObservationCurveEntry
import SEAEntryPrimalityWork

set_option autoImplicit false
set_option Elab.async false

/-! Once-only original SEA entry, in source order: size/discriminant,
manual field predicate, then the explicit/default matching-budget guard.
Primality is never inferred from the predicate's Boolean. The raw byte
table is arbitrary and includes the bounded sampler's abort outcomes. -/
namespace Cryptopals.SEAObservationEntryWork

open SchoofCrtStepWork

inductive Failure where
  | curve | primality | sampling | matchingBudget
  deriving DecidableEq

structure Report where
  accepted : Bool
  failure : Option Failure
  primalityCalls : Nat
  work : Nat

def matchingValue (p : Nat) (raw : Option Int) : Int := raw.getD (p.size * p.size : Nat)

def matchingCost (p : Nat) (raw : Option Int) : Nat :=
  charge p 0 + (if raw.isSome then 1 else charge p.size p.size + 4) +
    charge (matchingValue p raw) 0 + 5

def compute (csharp : Bool) (p : Nat) (a b : Int) (raw : Option Int)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) : Report :=
  let guard := SEAObservationCurveEntry.compute csharp p a b
  if guard.accepted then
    let checked := SEAEntryPrimalityWork.compute csharp p rounds cap tables
    let paid := guard.work + checked.work
    match checked.value with
    | none => ⟨false, some .sampling, 1, paid + 2⟩
    | some false => ⟨false, some .primality, 1, paid + 2⟩
    | some true =>
        let cost := matchingCost p raw
        if 0 ≤ matchingValue p raw then ⟨true, none, 1, paid + cost + 3⟩
        else ⟨false, some .matchingBudget, 1, paid + cost + 3⟩
  else ⟨false, some .curve, 0, guard.work + 1⟩

def budget (p : Nat) (a b : Int) (raw : Option Int) (rounds cap : Nat) : Nat :=
  SEAObservationCurveEntry.budget p a b + SEAEntryPrimalityWork.budget p rounds cap + matchingCost p raw + 3

theorem accepted_iff (csharp : Bool) (p : Nat) (a b : Int) (raw : Option Int)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    (compute csharp p a b raw rounds cap tables).accepted = true ↔
      (SEAObservationCurveEntry.compute csharp p a b).accepted = true ∧
      (SEAEntryPrimalityWork.compute csharp p rounds cap tables).value = some true ∧
      0 ≤ matchingValue p raw := by
  unfold compute
  dsimp only
  split
  · rename_i curve
    cases tested : (SEAEntryPrimalityWork.compute csharp p rounds cap tables).value with
    | none => simp only [tested, reduceCtorEq, Bool.false_eq_true, false_and, and_false]
    | some value =>
        cases value <;>
          simp only [tested, Bool.false_eq_true, reduceCtorEq, false_and, and_false,
            curve, true_and, and_true] <;> split <;> simp_all only [ite_true, ite_false, Bool.false_eq_true]
  · rename_i rejected
    simp only [Bool.false_eq_true, rejected, false_and]

theorem calls_exactly_once (csharp : Bool) (p : Nat) (a b : Int) (raw : Option Int)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    (compute csharp p a b raw rounds cap tables).primalityCalls =
      if (SEAObservationCurveEntry.compute csharp p a b).accepted then 1 else 0 := by
  unfold compute
  dsimp only
  split
  · split
    · rfl
    · split <;> rfl
    · rfl
  · rfl

theorem calls_le_one (csharp : Bool) (p : Nat) (a b : Int) (raw : Option Int)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) :
    (compute csharp p a b raw rounds cap tables).primalityCalls ≤ 1 := by
  rw [calls_exactly_once]
  split <;> omega

theorem rejected_curve (csharp : Bool) (p : Nat) (a b : Int) (raw : Option Int)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (rejected : (SEAObservationCurveEntry.compute csharp p a b).accepted = false) :
    (compute csharp p a b raw rounds cap tables).failure = some .curve ∧
      (compute csharp p a b raw rounds cap tables).primalityCalls = 0 ∧
      (compute csharp p a b raw rounds cap tables).work = (SEAObservationCurveEntry.compute csharp p a b).work + 1 := by
  simp only [compute, rejected, Bool.false_eq_true, ite_false]
  exact ⟨rfl, rfl, rfl⟩

theorem accepted_curve (csharp : Bool) (p : Nat) (a b : Int) (raw : Option Int)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (accepted : (compute csharp p a b raw rounds cap tables).accepted = true) :
    (SEAObservationCurveEntry.compute csharp p a b).accepted = true :=
  ((accepted_iff csharp p a b raw rounds cap tables).mp accepted).1

theorem complete_cost (csharp : Bool) (p : Nat) (a b : Int) (raw : Option Int)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p - 3)) :
    (compute csharp p a b raw rounds cap tables).work ≤ budget p a b raw rounds cap := by
  have guard := SEAObservationCurveEntry.complete_cost csharp p a b
  have checked := SEAEntryPrimalityWork.complete_cost csharp p rounds cap tables wordWidth
  unfold compute
  dsimp only
  split
  · dsimp only
    split
    · dsimp only; unfold budget; omega
    · split <;> dsimp only <;> unfold budget <;> omega
    · dsimp only; unfold budget; omega
  · dsimp only; unfold budget; omega

end Cryptopals.SEAObservationEntryWork
