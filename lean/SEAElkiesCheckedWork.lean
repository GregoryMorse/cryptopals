import SEAElkiesCheckedGuards
import SEAElkiesCheckedTail

set_option autoImplicit false
set_option Elab.async false

/-! Complete arithmetic composition of the public checked eigenvalue
wrapper on arbitrary raw kernel arrays. Argument errors, ordinary
rejection, and a returned eigenvalue are distinct outcomes. The complete
bound uses only original inputs and includes every rejected prefix. -/
namespace Cryptopals.SEAElkiesCheckedWork

open SEAElkiesOriginalImageInputs

structure Report where
  result : Option (Option Nat)
  cost : Nat
  membershipCalls : Nat

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (kernel : List Int)

noncomputable def compute : Report :=
  let header := SEAMembershipHeaderWork.compute csharp p ell
  if acceptedHeader : header.accepted=true then
    let curve := SEAElkiesCheckedGuards.curve csharp p a b
    if curve.accepted then
      let shape := SEAElkiesCheckedGuards.shape ell kernel
      if acceptedShape : shape.accepted=true then
        have ready := (SEAMembershipHeaderWork.accepted_iff csharp p ell).mp acceptedHeader
        have positive := SEAElkiesCheckedGuards.shape_positive ell ready.2.1 kernel acceptedShape
        let tail := SEAElkiesCheckedTail.compute csharp p a b ell kernel.dropLast ready.1 ready.2.1 positive
        ⟨some tail.answer,header.work+curve.work+shape.work+tail.cost+4,tail.membershipCalls⟩
      else ⟨some none,header.work+curve.work+shape.work+3,0⟩
    else ⟨none,header.work+curve.work+2,0⟩
  else ⟨none,header.work+1,0⟩

noncomputable def tailBudget : Nat :=
  if valid : 3 < p ∧ 3 ≤ ell ∧ 0 < kernel.dropLast.length then
    SEAElkiesCheckedTail.budget csharp p a b ell kernel.dropLast valid.2.1 valid.2.2
  else 0

noncomputable def budget : Nat :=
  SEAKernelHeaderWork.budget p ell+
    SEAElkiesCheckedGuards.curveBudget p (height p a b kernel.dropLast 1 none)+
    SEAElkiesCheckedGuards.shapeBudget ell (cellBits kernel) kernel.length+
    tailBudget csharp p a b ell kernel+4

attribute [local irreducible] SEAMembershipHeaderWork.compute SEAElkiesCheckedGuards.curve
  SEAElkiesCheckedGuards.shape SEAElkiesCheckedTail.compute

theorem complete_cost : (compute csharp p a b ell kernel).cost ≤ budget csharp p a b ell kernel := by
  have header := SEAMembershipHeaderWork.complete_cost csharp p ell
  have params := parameter_bits p a b kernel.dropLast 1 none
  have curve := SEAElkiesCheckedGuards.curve_cost csharp p (height p a b kernel.dropLast 1 none)
    (Fact.out : Nat.Prime p).pos a b params.1 params.2.1
  have shape := SEAElkiesCheckedGuards.shape_cost ell (cellBits kernel) kernel (member_bits kernel)
  unfold compute
  dsimp only
  split_ifs with acceptedHeader acceptedCurve acceptedShape
  · have ready := (SEAMembershipHeaderWork.accepted_iff csharp p ell).mp acceptedHeader
    have positive := SEAElkiesCheckedGuards.shape_positive ell ready.2.1 kernel acceptedShape
    have tail := SEAElkiesCheckedTail.complete_cost csharp p a b ell kernel.dropLast ready.1 ready.2.1 positive
    have domain : 3 < p ∧ 3 ≤ ell ∧ 0 < kernel.dropLast.length := ⟨ready.1,ready.2.1,positive⟩
    unfold budget tailBudget
    rw [dite_eq_left domain]
    dsimp only
    omega
  · dsimp only
    unfold budget
    omega
  · dsimp only
    unfold budget
    omega
  · dsimp only
    unfold budget
    omega

theorem header_rejection_prefix (rejected : (SEAMembershipHeaderWork.compute csharp p ell).accepted≠true) :
    compute csharp p a b ell kernel=⟨none,(SEAMembershipHeaderWork.compute csharp p ell).work+1,0⟩ := by
  simp only [compute,dite_eq_right rejected]

theorem curve_rejection_prefix (header : (SEAMembershipHeaderWork.compute csharp p ell).accepted=true)
    (rejected : (SEAElkiesCheckedGuards.curve csharp p a b).accepted=false) :
    compute csharp p a b ell kernel=⟨none,(SEAMembershipHeaderWork.compute csharp p ell).work+
      (SEAElkiesCheckedGuards.curve csharp p a b).work+2,0⟩ := by
  simp only [compute,dite_eq_left header,rejected,Bool.false_eq_true,ite_false]

theorem shape_rejection_prefix (header : (SEAMembershipHeaderWork.compute csharp p ell).accepted=true)
    (curve : (SEAElkiesCheckedGuards.curve csharp p a b).accepted=true)
    (rejected : (SEAElkiesCheckedGuards.shape ell kernel).accepted≠true) :
    compute csharp p a b ell kernel=⟨some none,(SEAMembershipHeaderWork.compute csharp p ell).work+
      (SEAElkiesCheckedGuards.curve csharp p a b).work+(SEAElkiesCheckedGuards.shape ell kernel).work+3,0⟩ := by
  simp only [compute,dite_eq_left header,ite_eq_left curve,dite_eq_right rejected]

theorem returned_guards (value : Nat) (returned : (compute csharp p a b ell kernel).result=some (some value)) :
    (SEAMembershipHeaderWork.compute csharp p ell).accepted=true ∧
      (SEAElkiesCheckedGuards.curve csharp p a b).accepted=true ∧
      (SEAElkiesCheckedGuards.shape ell kernel).accepted=true := by
  unfold compute at returned
  dsimp only at returned
  split_ifs at returned with header curve shape
  · exact ⟨header,curve,shape⟩
  all_goals cases returned

theorem returned_tail (value : Nat) (returned : (compute csharp p a b ell kernel).result=some (some value)) :
    ∃ (field : 3 < p) (level : 3 ≤ ell) (positive : 0 < kernel.dropLast.length),
      (SEAElkiesCheckedTail.compute csharp p a b ell kernel.dropLast field level positive).answer=some value := by
  obtain ⟨header,curve,shape⟩ := returned_guards csharp p a b ell kernel value returned
  have ready := (SEAMembershipHeaderWork.accepted_iff csharp p ell).mp header
  have positive := SEAElkiesCheckedGuards.shape_positive ell ready.2.1 kernel shape
  refine ⟨ready.1,ready.2.1,positive,?_⟩
  simpa only [compute,dite_eq_left header,ite_eq_left curve,dite_eq_left shape,Option.some.injEq] using returned

theorem returned_bound (value : Nat) (returned : (compute csharp p a b ell kernel).result=some (some value)) :
    value < ell := by
  obtain ⟨field,level,positive,tail⟩ := returned_tail csharp p a b ell kernel value returned
  exact SEAElkiesCheckedTail.returned_bound csharp p a b ell kernel.dropLast field level positive value tail

theorem returned_division_factor (value : Nat) (returned : (compute csharp p a b ell kernel).result=some (some value)) :
    SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p kernel) ∣
      (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int) := by
  obtain ⟨field,level,positive,tail⟩ := returned_tail csharp p a b ell kernel value returned
  have shape := (returned_guards csharp p a b ell kernel value returned).2.2
  have encoding := SEAElkiesCheckedGuards.shape_encoding ell kernel shape
  have factor := SEAElkiesCheckedTail.returned_division_factor csharp p a b ell kernel.dropLast field level positive value tail
  simpa only [SEAKernelGcdMeaning.parent,SEAKernelGcdRawFinish.kernel,encoding] using factor

end Cryptopals.SEAElkiesCheckedWork
