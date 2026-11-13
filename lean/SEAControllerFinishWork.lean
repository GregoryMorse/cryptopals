import SEARestrictionProductWork
import SEAMatchRestrictionWork

set_option autoImplicit false
set_option Elab.async false

/-! Literal mathematical finish checks: the tighter Hasse guard, retained
restriction membership, a fresh full-modulus loop, and raw order arithmetic.
All rejected branches keep their already paid work. Tuple/report packaging
is covered by the terminal constant and the observation-length copy fee. -/
namespace Cryptopals.SEAControllerFinishWork

open SEAControllerFallback SEAControllerPrimePartition59 SchoofCrtStepWork

structure Report where
  result : Except Unit (Int × Nat)
  work : Nat

def ceiling (root : Nat) : Int := 2*(root : Int)+1

def guardCost (root : Nat) (trace : Int) : Nat :=
  charge (root : Int) 2 + charge (2*(root : Int)) 1 + charge trace 0 + charge |trace| (ceiling root) + 9

def orderCost (p : Nat) (trace : Int) : Nat := charge (p : Int) 1 + charge ((p : Int)+1) trace + 4

def compute (csharp : Bool) (p root : Nat) (trace : Int) (observations : List Observation) : Report :=
  let guarded := guardCost root trace
  if ceiling root < |trace| then ⟨.error (), guarded+1⟩ else
    let checked := SEAMatchRestrictionWork.scan csharp trace observations
    if checked.accepted then
      let modulus := SEARestrictionProductWork.run observations 1
      ⟨.ok ((p : Int)+1-trace, modulus.value),
        guarded+checked.work+modulus.work+orderCost p trace+observations.length+8⟩
    else ⟨.error (), guarded+checked.work+2⟩

def budget (p root : Nat) (trace : Int) (observations : List Observation) : Nat :=
  guardCost root trace + SEAMatchRestrictionWork.budget trace.natAbs.size observations +
    SEARestrictionProductWork.budget 1 observations + orderCost p trace + observations.length + 8

attribute [local irreducible] SEAMatchRestrictionWork.scan SEARestrictionProductWork.run

theorem complete_cost (csharp : Bool) (p root : Nat) (trace : Int) (observations : List Observation)
    (positive : ∀ item ∈ observations, 0 < item.ell) :
    (compute csharp p root trace observations).work ≤ budget p root trace observations := by
  have checked := SEAMatchRestrictionWork.complete_cost csharp trace observations trace.natAbs.size positive (Nat.le_refl _)
  have modulus := SEARestrictionProductWork.complete_cost observations 1
  unfold compute
  dsimp only
  split
  · dsimp only [budget]; omega
  · split <;> dsimp only [budget] <;> omega

theorem accepted (csharp : Bool) (p root : Nat) (trace : Int) (observations : List Observation)
    (positive : ∀ item ∈ observations, 0 < item.ell)
    (within : |trace| ≤ ceiling root) (checked : SEAMatchRestrictionWork.Checks trace observations) :
    (compute csharp p root trace observations).result = .ok ((p : Int)+1-trace, product observations) := by
  have passes := (SEAMatchRestrictionWork.scan_accepted csharp trace observations positive).mpr checked
  simp only [compute, not_lt_of_ge within, ite_false, passes, ite_true,
    SEARestrictionProductWork.returned_value, Nat.one_mul]

theorem returned_checks (csharp : Bool) (p root : Nat) (trace : Int) (observations : List Observation)
    (positive : ∀ item ∈ observations, 0 < item.ell) (value : Int × Nat)
    (returned : (compute csharp p root trace observations).result = .ok value) :
    |trace| ≤ ceiling root ∧ SEAMatchRestrictionWork.Checks trace observations ∧
      value = ((p : Int)+1-trace, product observations) := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · rename_i bounded
    split at returned
    · rename_i checked
      refine ⟨by omega, (SEAMatchRestrictionWork.scan_accepted csharp trace observations positive).mp checked, ?_⟩
      have same := Except.ok.inj returned
      simpa only [SEARestrictionProductWork.returned_value, Nat.one_mul] using same.symm
    · cases returned

theorem actual_order (csharp : Bool) (p root : Nat) (actual : Int) (observations : List Observation)
    (positive : ∀ item ∈ observations, 0 < item.ell)
    (within : |actual| ≤ ceiling root) (canonical : SEAMatchRestrictionWork.Canonical observations)
    (retained : ∀ item ∈ observations, Retains actual item) :
    (compute csharp p root actual observations).result = .ok ((p : Int)+1-actual, product observations) :=
  accepted csharp p root actual observations positive within
    (SEAMatchRestrictionWork.checks_from_retains actual observations canonical retained)

theorem host_agreement (p root : Nat) (trace : Int) (observations : List Observation)
    (positive : ∀ item ∈ observations, 0 < item.ell) :
    (compute false p root trace observations).result = (compute true p root trace observations).result := by
  have same := SEAMatchRestrictionWork.host_agreement trace observations positive
  simp only [compute, same]
  split
  · rfl
  · split <;> rfl

end Cryptopals.SEAControllerFinishWork
