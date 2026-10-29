import SEAClassicTargetValues
import SEAHeightProgramSemantics
import SEAElkiesProposalProgram59

set_option autoImplicit false
set_option maxRecDepth 20000
set_option maxHeartbeats 2000000

/-! Pure field interpretation of both literal classic regular schedules.
Integer powers, modular powers and normalization have their established
field meanings. This identifies the source expressions with the existing
paper proposal before composing successful integer execution. -/
namespace Cryptopals.SEAClassicFieldProgram

open SEAHeightProgram SEAHeightProgramSemantics SEAClassicRawSyntax

variable {F : Type} [Field F]

def operation (partials : F → F → Nat → Nat → F) : Operation → F → F → F
  | .constant n,_,_ => n
  | .neg,left,_ => -left
  | .add,left,right => left+right
  | .sub,left,right => left-right
  | .mul,left,right => left*right
  | .normalize,left,_ => left
  | .inverse,left,_ => left⁻¹
  | .integerPower n,left,_ | .modularPower n,left,_ => left^n
  | .quotientPower divisor,left,_ => left^(12/divisor)
  | .partialDerivative dx dy,left,right => partials left right dx dy

def paper (partials : F → F → Nat → Nat → F) : SEAElkiesProposalProgram59.Arithmetic F :=
  ⟨Nat.cast,(·+·),(·-·),(·*·),(·/·),Neg.neg,(·^·),partials⟩

def initial (a b g : F) (i : Nat) : F := if i=0 then a else if i=1 then b else if i=2 then g else 0

def regular (partials : F → F → Nat → Nat → F) (csharp : Bool) (ell s : Nat) (a b g : F) :
    SEAClassicTargetValues.Target F :=
  SEAClassicTargetValues.regular csharp (evaluate (operation partials)
    (SEAClassicBranchLayout.prepare csharp ell s++SEAClassicBranchLayout.suffix csharp true ell s) 3 (initial a b g))

theorem regular_a (partials : F → F → Nat → Nat → F) (csharp : Bool) (ell s : Nat) (a b g : F) :
    (regular partials csharp ell s a b g).a=(SEAElkiesProposalProgram59.genericProposal (paper partials) ell s a b g).a := by
  cases csharp <;> dsimp only [regular,operation,paper,initial,SEAClassicTargetValues.regular,
    SEAClassicBranchLayout.prepare,SEAClassicBranchLayout.suffix,SEAClassicTargetProgram.pythonPrepareCode,
    SEAClassicTargetProgram.pythonRegularCode,SEAClassicTargetProgram.csharpPrepareCode,
    SEAClassicTargetProgram.csharpRegularCode,evaluate,SEAElkiesProposalProgram59.genericProposal,
    Function.update_apply]
  all_goals simp only [div_eq_mul_inv,pow_succ,pow_zero,one_mul,mul_one,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,neg_mul,mul_neg,neg_neg]

theorem regular_b (partials : F → F → Nat → Nat → F) (csharp : Bool) (ell s : Nat) (a b g : F) :
    (regular partials csharp ell s a b g).b=(SEAElkiesProposalProgram59.genericProposal (paper partials) ell s a b g).b := by
  cases csharp <;> dsimp only [regular,operation,paper,initial,SEAClassicTargetValues.regular,
    SEAClassicBranchLayout.prepare,SEAClassicBranchLayout.suffix,SEAClassicTargetProgram.pythonPrepareCode,
    SEAClassicTargetProgram.pythonRegularCode,SEAClassicTargetProgram.csharpPrepareCode,
    SEAClassicTargetProgram.csharpRegularCode,evaluate,SEAElkiesProposalProgram59.genericProposal,
    Function.update_apply]
  all_goals simp only [div_eq_mul_inv,pow_succ,pow_zero,one_mul,mul_one,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,neg_mul,mul_neg,neg_neg]

theorem regular_sum (partials : F → F → Nat → Nat → F) (csharp : Bool) (ell s : Nat) (a b g : F) :
    (regular partials csharp ell s a b g).sum=(SEAElkiesProposalProgram59.genericProposal (paper partials) ell s a b g).coordinateSum := by
  cases csharp <;> dsimp only [regular,operation,paper,initial,SEAClassicTargetValues.regular,
    SEAClassicBranchLayout.prepare,SEAClassicBranchLayout.suffix,SEAClassicTargetProgram.pythonPrepareCode,
    SEAClassicTargetProgram.pythonRegularCode,SEAClassicTargetProgram.csharpPrepareCode,
    SEAClassicTargetProgram.csharpRegularCode,evaluate,SEAElkiesProposalProgram59.genericProposal,
    Function.update_apply]
  all_goals simp only [div_eq_mul_inv,pow_succ,pow_zero,one_mul,mul_one,Int.cast_ofNat,Int.cast_natCast,Int.cast_neg,neg_mul,mul_neg,neg_neg]

end Cryptopals.SEAClassicFieldProgram
