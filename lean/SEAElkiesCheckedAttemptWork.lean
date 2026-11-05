import SEAElkiesConstructedKernelWork
import SEAElkiesTraceFinishWork

set_option autoImplicit false
set_option Elab.async false

/-! The checked eigenvalue and final trace suffix of one actual root
attempt. Argument rejection, ordinary rejection and inverse failure keep
their exact reached work. A returned checked value justifies the inverse. -/
namespace Cryptopals.SEAElkiesCheckedAttemptWork

open SEAWorkResult

structure Value where
  root : Int
  target : Int×Int×Int
  kernel : List Int
  eigenvalue : Nat
  trace : Nat

def finish (csharp : Bool) (p ell : Nat) (root : Int) (target : Int×Int×Int) (kernel : List Int) (eigenvalue : Nat) : Result Value :=
  let result := SEAElkiesTraceFinishWork.compute csharp p ell eigenvalue
  ⟨result.value.map (fun trace => ⟨root,target,kernel,eigenvalue,trace⟩),result.work+4⟩

noncomputable def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (ell : Nat) (root : Int) (target : Int×Int×Int) (kernel : List Int) : Result Value :=
  let checked := SEAElkiesCheckedWork.compute csharp p a b ell kernel
  match checked.result with
  | none => ⟨none,checked.cost+2⟩
  | some none => ⟨none,checked.cost+2⟩
  | some (some eigenvalue) =>
      let result := finish csharp p ell root target kernel eigenvalue
      ⟨result.value,checked.cost+result.work+3⟩

noncomputable def budget (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) : Nat :=
  SEAElkiesCheckedKernelEnvelope.budget csharp p a b ell (SEAKernelConstructionPrograms.degree ell)+
    SEAElkiesTraceFinishWork.budget p ell+7

attribute [local irreducible] SEAElkiesCheckedWork.compute SEAElkiesTraceFinishWork.compute

theorem finish_cost (csharp : Bool) (p ell : Nat) (positive : 0<ell) (root : Int)
    (target : Int×Int×Int) (kernel : List Int) (eigenvalue : Nat) (bounded : eigenvalue<ell) :
    (finish csharp p ell root target kernel eigenvalue).work≤SEAElkiesTraceFinishWork.budget p ell+4 :=
  Nat.add_le_add_right (SEAElkiesTraceFinishWork.complete_cost csharp p ell eigenvalue positive bounded) 4

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (kernel : List Int)
    (built : (SEAKernelConstructionPrograms.compute csharp p ell a b target.1 target.2.1 target.2.2).value=some kernel) :
    (compute csharp p a b ell root target kernel).work≤budget csharp p a b ell := by
  have checkedCost := SEAElkiesConstructedKernelWork.checked_complete_cost csharp p ell a b target.1 target.2.1 target.2.2 kernel built
  unfold compute
  dsimp only
  cases checked : (SEAElkiesCheckedWork.compute csharp p a b ell kernel).result with
  | none => dsimp only; unfold budget; omega
  | some answer =>
      cases answer with
      | none => dsimp only; unfold budget; omega
      | some eigenvalue =>
          have prime := ((SEAMembershipHeaderWork.accepted_iff csharp p ell).mp
            (SEAElkiesCheckedWork.returned_guards csharp p a b ell kernel eigenvalue checked).1).2.2.1
          have cost := finish_cost csharp p ell prime.pos root target kernel eigenvalue
            (SEAElkiesCheckedWork.returned_bound csharp p a b ell kernel eigenvalue checked)
          dsimp only
          unfold budget
          omega

theorem finish_returned (csharp : Bool) (p ell : Nat) (root : Int) (target : Int×Int×Int) (kernel : List Int)
    (eigenvalue : Nat) (value : Value) (returned : (finish csharp p ell root target kernel eigenvalue).value=some value) :
    (SEAElkiesTraceFinishWork.compute csharp p ell eigenvalue).value=some value.trace ∧
      value.root=root ∧ value.target=target ∧ value.kernel=kernel ∧ value.eigenvalue=eigenvalue := by
  unfold finish at returned
  dsimp only at returned
  cases found : (SEAElkiesTraceFinishWork.compute csharp p ell eigenvalue).value with
  | none => rw [found] at returned; cases returned
  | some trace =>
      rw [found] at returned
      have same := Option.some.inj returned
      subst value
      exact ⟨found,rfl,rfl,rfl,rfl⟩

theorem returned_inputs (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (kernel : List Int) (value : Value)
    (returned : (compute csharp p a b ell root target kernel).value=some value) :
    (SEAElkiesCheckedWork.compute csharp p a b ell kernel).result=some (some value.eigenvalue) ∧
      (SEAElkiesTraceFinishWork.compute csharp p ell value.eigenvalue).value=some value.trace ∧
      value.root=root ∧ value.target=target ∧ value.kernel=kernel := by
  unfold compute at returned
  dsimp only at returned
  cases checked : (SEAElkiesCheckedWork.compute csharp p a b ell kernel).result with
  | none => rw [checked] at returned; cases returned
  | some answer =>
      cases answer with
      | none => rw [checked] at returned; cases returned
      | some eigenvalue =>
          rw [checked] at returned
          have parts := finish_returned csharp p ell root target kernel eigenvalue value returned
          refine ⟨?_,?_,parts.2.1,parts.2.2.1,parts.2.2.2.1⟩
          · simpa only [parts.2.2.2.2] using checked
          · simpa only [parts.2.2.2.2] using parts.1

theorem returned_trace_range (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (kernel : List Int) (value : Value)
    (returned : (compute csharp p a b ell root target kernel).value=some value) : value.trace<ell := by
  have inputs := returned_inputs csharp p a b ell root target kernel value returned
  have prime := ((SEAMembershipHeaderWork.accepted_iff csharp p ell).mp
    (SEAElkiesCheckedWork.returned_guards csharp p a b ell kernel value.eigenvalue inputs.1).1).2.2.1
  exact SEAElkiesTraceFinishWork.returned_range csharp p ell value.eigenvalue value.trace prime.pos inputs.2.1

end Cryptopals.SEAElkiesCheckedAttemptWork
