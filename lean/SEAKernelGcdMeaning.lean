import SEAKernelGcdScreens
import SEAAtkinGcdCheck

set_option autoImplicit false
set_option Elab.async false

/-! The executed derivative/cubic screens accept exactly a square-free
kernel coprime to the short-curve cubic. Thus every kernel root, also in
an extension field, has nonzero cubic value. No favorable gcd transcript
or nonvanishing root value is a premise. -/
namespace Cryptopals.SEAKernelGcdMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SEAKernelGcdRawFinish

noncomputable def parent (p : Nat) (low : List Int) : (ZMod p)[X] :=
  fromCoefficients (castCoefficients p (kernel low))

theorem accepted_iff_coprime (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int) :
    (SEAKernelGcdScreens.compute csharp p a b low).accepted=true ↔
      IsCoprime (parent p low) (parent p low).derivative ∧
      IsCoprime (parent p low) (cubic (a : ZMod p) (b : ZMod p)) := by
  rw [SEAKernelGcdScreens.accepted_iff,SEAAtkinGcdCheck.source_gcd_length_one_iff_coprime,
    SEAAtkinGcdCheck.source_gcd_length_one_iff_coprime,EuclideanDomain.gcd_isUnit_iff,EuclideanDomain.gcd_isUnit_iff]
  have inputs := SEAKernelValidationInputs.field_inputs csharp p a b (kernel low)
  rw [inputs.1,inputs.2]
  rfl

theorem accepted_iff_squarefree (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int) :
    (SEAKernelGcdScreens.compute csharp p a b low).accepted=true ↔
      Squarefree (parent p low) ∧ IsCoprime (parent p low) (cubic (a : ZMod p) (b : ZMod p)) := by
  rw [accepted_iff_coprime,← Polynomial.separable_def,PerfectField.separable_iff_squarefree]

theorem accepted_separable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (accepted : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true) : (parent p low).Separable :=
  (Polynomial.separable_def (parent p low)).mpr ((accepted_iff_coprime csharp p a b low).mp accepted).1

theorem root_has_nonzero_cubic (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (accepted : (SEAKernelGcdScreens.compute csharp p a b low).accepted=true)
    {F : Type*} [Field F] (hom : ZMod p →+* F) (root : F) (kernelRoot : ((parent p low).map hom).eval root=0) :
    root^3+hom (a : ZMod p)*root+hom (b : ZMod p)≠0 := by
  have coprime := ((accepted_iff_coprime csharp p a b low).mp accepted).2
  rcases coprime with ⟨u,v,identity⟩
  intro vanished
  have cubicRoot : ((cubic (a : ZMod p) (b : ZMod p)).map hom).eval root=0 := by
    simpa only [cubic,Polynomial.map_add,Polynomial.map_pow,Polynomial.map_X,Polynomial.map_mul,Polynomial.map_C,
      Polynomial.eval_add,Polynomial.eval_pow,Polynomial.eval_X,Polynomial.eval_mul,Polynomial.eval_C] using vanished
  have evaluated := congrArg (fun value : (ZMod p)[X] => (value.map hom).eval root) identity
  simp only [Polynomial.map_add,Polynomial.map_mul,Polynomial.map_one,Polynomial.eval_add,Polynomial.eval_mul,
    Polynomial.eval_one,kernelRoot,cubicRoot] at evaluated
  simp at evaluated

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int) :
    (SEAKernelGcdScreens.compute false p a b low).accepted=(SEAKernelGcdScreens.compute true p a b low).accepted := by
  have same : (SEAKernelGcdScreens.compute false p a b low).accepted=true ↔
      (SEAKernelGcdScreens.compute true p a b low).accepted=true := by
    rw [accepted_iff_coprime,accepted_iff_coprime]
  cases first : (SEAKernelGcdScreens.compute false p a b low).accepted <;>
    cases second : (SEAKernelGcdScreens.compute true p a b low).accepted <;> simp_all

end Cryptopals.SEAKernelGcdMeaning
