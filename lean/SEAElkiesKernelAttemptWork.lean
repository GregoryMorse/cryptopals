import SEAElkiesCheckedAttemptWork
import SEAVeluTargetCheck

set_option autoImplicit false
set_option Elab.async false

/-! One constructed-kernel attempt in source order: actual series kernel,
fresh separate Vélu comparison, checked eigenvalue/membership, and final
trace. No separate helper is skipped or charged as if it were cached. -/
namespace Cryptopals.SEAElkiesKernelAttemptWork

open SEAWorkResult SEAElkiesKernelPriceInputs

abbrev Value := SEAElkiesCheckedAttemptWork.Value

noncomputable def verify (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (ell : Nat) (root : Int) (target : Int×Int×Int) (kernel : List Int) : Result Value :=
  let velu := SEAVeluTargetCheck.compute csharp p a b kernel target
  if velu.value=some true then
    let checked := SEAElkiesCheckedAttemptWork.compute csharp p a b ell root target kernel
    ⟨checked.value,velu.work+checked.work+2⟩
  else ⟨none,velu.work+1⟩

noncomputable def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (ell : Nat) (root : Int) (target : Int×Int×Int) : Result Value :=
  bind (SEAKernelConstructionPrograms.compute csharp p ell a b target.1 target.2.1 target.2.2)
    (verify csharp p a b ell root target)

def kernelBudget (p : Nat) (a b : Int) (ell : Nat) : Nat :=
  SEAKernelConstructionPrograms.budget p (parameterHeight p a b) ell

def veluBudget (p : Nat) (a b : Int) (ell : Nat) : Nat :=
  SEAVeluTargetCheck.budget p (parameterHeight p a b) p.size p.size (SEAKernelConstructionPrograms.degree ell+1)

noncomputable def verifyBudget (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) : Nat :=
  veluBudget p a b ell+SEAElkiesCheckedAttemptWork.budget csharp p a b ell+2

noncomputable def budget (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) : Nat :=
  kernelBudget p a b ell+verifyBudget csharp p a b ell+1

theorem parameter_bounds (p : Nat) (a b : Int) :
    p.size≤parameterHeight p a b ∧ a.natAbs.size≤parameterHeight p a b ∧ b.natAbs.size≤parameterHeight p a b := by
  unfold parameterHeight
  omega

attribute [local irreducible] SEAVeluTargetCheck.compute SEAElkiesCheckedAttemptWork.compute SEAKernelConstructionPrograms.compute

theorem verify_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (canonical : SEAVeluPreparedWork.Canonical p target) (kernel : List Int)
    (built : (SEAKernelConstructionPrograms.compute csharp p ell a b target.1 target.2.1 target.2.2).value=some kernel) :
    (verify csharp p a b ell root target kernel).work≤verifyBudget csharp p a b ell := by
  have parameters := parameter_bounds p a b
  have length := (SEAKernelConstructionHost.returned_answer csharp p ell a b target.1 target.2.1 target.2.2 kernel built).1
  have velu := (SEAVeluTargetCheck.complete_bounded csharp p (parameterHeight p a b) p.size p.size
    a b parameters.2.1 parameters.2.2 kernel
    (SEAElkiesConstructedKernelMeaning.returned_bits csharp p ell a b target.1 target.2.1 target.2.2 kernel built)
    target (SEAVeluTargetNormalize.canonical_within p target canonical)).1
  have veluPrice : SEAVeluTargetCheck.budget p (parameterHeight p a b) p.size p.size kernel.length=veluBudget p a b ell := by
    unfold veluBudget
    rw [length]
  have veluCost := velu.trans_eq veluPrice
  have checked := SEAElkiesCheckedAttemptWork.complete_cost csharp p a b ell root target kernel built
  unfold verify
  dsimp only
  split_ifs <;> dsimp only <;> unfold verifyBudget <;> omega

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (canonical : SEAVeluPreparedWork.Canonical p target) :
    (compute csharp p a b ell root target).work≤budget csharp p a b ell := by
  have parameters := parameter_bounds p a b
  have targetBits := SEAVeluTargetNormalize.canonical_within p target canonical
  have kernelCost := SEAKernelConstructionPrograms.complete_cost csharp p (parameterHeight p a b) ell
    a b target.1 target.2.1 target.2.2 parameters.2.1 parameters.2.2
    (targetBits.1.trans parameters.1) (targetBits.2.1.trans parameters.1) (targetBits.2.2.trans parameters.1)
  exact (bind_bounded
    (fun kernel => (SEAKernelConstructionPrograms.compute csharp p ell a b target.1 target.2.1 target.2.2).value=some kernel)
    (fun _ => True) (kernelBudget p a b ell) (verifyBudget csharp p a b ell) _ _
    ⟨kernelCost,fun _ returned => returned⟩
    (fun kernel built => ⟨verify_cost csharp p a b ell root target canonical kernel built,fun _ _ => True.intro⟩)).1

theorem verify_returned (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (kernel : List Int) (value : Value)
    (returned : (verify csharp p a b ell root target kernel).value=some value) :
    (SEAVeluTargetCheck.compute csharp p a b kernel target).value=some true ∧
      (SEAElkiesCheckedAttemptWork.compute csharp p a b ell root target kernel).value=some value := by
  unfold verify at returned
  dsimp only at returned
  split_ifs at returned with velu
  · exact ⟨velu,returned⟩
  · cases returned

theorem returned_witness (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (value : Value)
    (returned : (compute csharp p a b ell root target).value=some value) :
    ∃ kernel,(SEAKernelConstructionPrograms.compute csharp p ell a b target.1 target.2.1 target.2.2).value=some kernel ∧
      (SEAVeluTargetCheck.compute csharp p a b kernel target).value=some true ∧
      (SEAElkiesCheckedAttemptWork.compute csharp p a b ell root target kernel).value=some value := by
  obtain ⟨kernel,built,verified⟩ := returned_bind _ _ value returned
  exact ⟨kernel,built,verify_returned csharp p a b ell root target kernel value verified⟩

theorem returned_fields (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (value : Value)
    (returned : (compute csharp p a b ell root target).value=some value) : value.root=root ∧ value.target=target := by
  obtain ⟨kernel,_,_,checked⟩ := returned_witness csharp p a b ell root target value returned
  have parts := SEAElkiesCheckedAttemptWork.returned_inputs csharp p a b ell root target kernel value checked
  exact ⟨parts.2.2.1,parts.2.2.2.1⟩

theorem returned_built_kernel (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (value : Value)
    (returned : (compute csharp p a b ell root target).value=some value) :
    (SEAKernelConstructionPrograms.compute csharp p ell a b target.1 target.2.1 target.2.2).value=some value.kernel := by
  obtain ⟨kernel,built,_,checked⟩ := returned_witness csharp p a b ell root target value returned
  have parts := SEAElkiesCheckedAttemptWork.returned_inputs csharp p a b ell root target kernel value checked
  simpa only [parts.2.2.2.2] using built

theorem returned_separate_velu (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (root : Int) (target : Int×Int×Int) (value : Value)
    (returned : (compute csharp p a b ell root target).value=some value) :
    SEAVeluSourceArrayHead.sourceArrayTarget (a : ZMod p) (b : ZMod p) (SchoofIntBridge.castCoefficients p value.kernel)=
      SEAVeluIntegerTargetBridge.castTarget p value.target := by
  obtain ⟨kernel,_,velu,checked⟩ := returned_witness csharp p a b ell root target value returned
  have parts := SEAElkiesCheckedAttemptWork.returned_inputs csharp p a b ell root target kernel value checked
  rw [parts.2.2.2.2,parts.2.2.2.1]
  exact SEAVeluTargetCheck.accepted_field_target csharp p a b kernel target velu

end Cryptopals.SEAElkiesKernelAttemptWork
