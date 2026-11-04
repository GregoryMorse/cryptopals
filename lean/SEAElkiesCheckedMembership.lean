import SEAElkiesCheckedWork
import SEAFreshMembershipMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Meaning of the actual wrapper's accepted validation. Kernel roots
have exact prime order over every field extension. The acceptance of the
fresh final membership call is derived from the complete wrapper result,
not provided as an independent favorable hypothesis. -/
namespace Cryptopals.SEAElkiesCheckedMembership

open Polynomial SchoofIntBridge SchoofTorsionRing

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (kernel : List Int)
variable (value : Nat) (returned : (SEAElkiesCheckedWork.compute csharp p a b ell kernel).result=some (some value))

theorem repeated_header_prevents_argument_error
    (header : (SEAMembershipHeaderWork.compute csharp p ell).accepted=true) :
    (SEAFreshMembershipWork.compute csharp p a b ell (some kernel.dropLast)).result.isSome=true := by
  rw [SEAFreshMembershipWork.monic_execution csharp p a b ell kernel.dropLast header]
  rfl

include value returned

theorem fresh_membership :
    (SEAFreshMembershipWork.compute csharp p a b ell (some kernel.dropLast)).result=some true := by
  obtain ⟨field,level,positive,tail⟩ := SEAElkiesCheckedWork.returned_tail csharp p a b ell kernel value returned
  exact SEAElkiesCheckedTail.returned_membership csharp p a b ell kernel.dropLast field level positive value tail

theorem auxiliary_prime : ell.Prime :=
  ((SEAMembershipHeaderWork.accepted_iff csharp p ell).mp
    (SEAElkiesCheckedWork.returned_guards csharp p a b ell kernel value returned).1).2.2.1

theorem curve_isElliptic : (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic := by
  obtain ⟨header,curve,_⟩ := SEAElkiesCheckedWork.returned_guards csharp p a b ell kernel value returned
  have field := ((SEAMembershipHeaderWork.accepted_iff csharp p ell).mp header).1
  exact SEAElkiesCheckedGuards.curve_isElliptic csharp p field a b curve

theorem squarefree : Squarefree (fromCoefficients (castCoefficients p kernel)) := by
  obtain ⟨field,level,positive,tail⟩ := SEAElkiesCheckedWork.returned_tail csharp p a b ell kernel value returned
  obtain ⟨passed,_,_,_⟩ := (SEAElkiesCheckedTail.returned_iff csharp p a b ell kernel.dropLast field level positive value).mp tail
  have result := ((SEAKernelGcdMeaning.accepted_iff_squarefree csharp p a b kernel.dropLast).mp passed).1
  have encoding := SEAElkiesCheckedGuards.shape_encoding ell kernel
    (SEAElkiesCheckedWork.returned_guards csharp p a b ell kernel value returned).2.2
  simpa only [SEAKernelGcdMeaning.parent,SEAKernelGcdRawFinish.kernel,encoding] using result

theorem root_has_nonzero_cubic {K : Type*} [Field K] (hom : ZMod p →+* K) (x : K)
    (kernelRoot : ((fromCoefficients (castCoefficients p kernel)).map hom).eval x=0) :
    x^3+hom (a : ZMod p)*x+hom (b : ZMod p)≠0 := by
  obtain ⟨field,level,positive,tail⟩ := SEAElkiesCheckedWork.returned_tail csharp p a b ell kernel value returned
  obtain ⟨passed,_,_,_⟩ := (SEAElkiesCheckedTail.returned_iff csharp p a b ell kernel.dropLast field level positive value).mp tail
  have encoding := SEAElkiesCheckedGuards.shape_encoding ell kernel
    (SEAElkiesCheckedWork.returned_guards csharp p a b ell kernel value returned).2.2
  apply SEAKernelGcdMeaning.root_has_nonzero_cubic csharp p a b kernel.dropLast passed hom x
  simpa only [SEAKernelGcdMeaning.parent,SEAKernelGcdRawFinish.kernel,encoding] using kernelRoot

theorem root_exact_order {K : Type*} [Field K] [DecidableEq K] (hom : ZMod p →+* K)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic] (x y : K)
    (point : (QuadraticTwistCount.shortCurve (a : K) (b : K)).Nonsingular x y)
    (kernelRoot : (fromCoefficients (castCoefficients p kernel)).eval₂ hom x=0) :
    addOrderOf (WeierstrassCurve.Affine.Point.some x y point)=ell := by
  have membership := fresh_membership csharp p a b ell kernel value returned
  have encoding := SEAElkiesCheckedGuards.shape_encoding ell kernel
    (SEAElkiesCheckedWork.returned_guards csharp p a b ell kernel value returned).2.2
  apply SEAFreshMembershipMeaning.accepted_root_exact_order csharp p a b ell kernel.dropLast membership hom x y point
  simpa only [SEAKernelGcdRawFinish.kernel,encoding] using kernelRoot

end Cryptopals.SEAElkiesCheckedMembership
