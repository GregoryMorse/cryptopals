import SEATonelliLoop59
import Mathlib.FieldTheory.Finite.Basic

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! Source initialization, Euler checks, p=3 mod 4 shortcut, and canonical
root choice. A failed bounded nonresidue search explicitly falls back;
once a nonresidue is found, no Tonelli order/root check can fail. -/
namespace Cryptopals.SEATonelliSource59

open SEATonelliStep59 SEATonelliLoop59

variable {F : Type*} [Field F]

def initial (value nonresidue : F) (odd exponent : Nat) : State F :=
  ⟨value^((odd+1)/2),value^odd,nonresidue^odd,exponent⟩

theorem half_exponent (p odd exponent : Nat) (positive : 0 < exponent)
    (factorization : p-1=odd*2^exponent) : odd*2^(exponent-1)=(p-1)/2 := by
  have product : p-1=(odd*2^(exponent-1))*2 := by
    calc
      p-1=odd*2^exponent := factorization
      _=odd*2^((exponent-1)+1) := by rw [Nat.sub_add_cancel positive]
      _=(odd*2^(exponent-1))*2 := by rw [pow_succ,Nat.mul_assoc]
  rw [product,Nat.mul_div_cancel]
  decide

theorem initial_invariant (value nonresidue : F) (p odd exponent : Nat)
    (positive : 0 < exponent) (oddLaw : odd%2=1) (factorization : p-1=odd*2^exponent)
    (euler : value^((p-1)/2)=1) (nonresidueEuler : nonresidue^((p-1)/2) = -1) :
    Invariant value (initial value nonresidue odd exponent) := by
  have half := half_exponent p odd exponent positive factorization
  refine ⟨positive,?_,?_,?_⟩
  · change (value^((odd+1)/2))^2=value*value^odd
    rw [← pow_mul,show (odd+1)/2*2=odd+1 by omega,pow_succ]
    ring
  · change (nonresidue^odd)^(2^(exponent-1)) = -1
    rw [← pow_mul,half,nonresidueEuler]
  · change (value^odd)^(2^(exponent-1))=1
    rw [← pow_mul,half,euler]

theorem initialized_run_complete [DecidableEq F] (value nonresidue : F) (p odd exponent : Nat)
    (positive : 0 < exponent) (oddLaw : odd%2=1) (factorization : p-1=odd*2^exponent)
    (euler : value^((p-1)/2)=1) (nonresidueEuler : nonresidue^((p-1)/2) = -1) :
    ∃ root updates, run (initial value nonresidue odd exponent)=some (root,updates) ∧
      root^2=value ∧ updates < exponent :=
  run_complete value _ (initial_invariant value nonresidue p odd exponent
    positive oddLaw factorization euler nonresidueEuler)

theorem shortcut_square (value : F) (p : Nat) (branch : p%4=3)
    (euler : value^((p-1)/2)=1) : (value^((p+1)/4))^2=value := by
  rw [← pow_mul,show (p+1)/4*2=(p-1)/2+1 by omega,pow_succ,euler,one_mul]

theorem square_euler (p : Nat) [Fact (Nat.Prime p)] (odd : p%2=1)
    (value : ZMod p) (nonzero : value≠0) (square : IsSquare value) :
    value^((p-1)/2)=1 := by
  obtain ⟨root,rootLaw⟩ := square
  have rootNZ : root≠0 := by intro zero; apply nonzero; rw [rootLaw,zero,mul_zero]
  rw [rootLaw,← pow_two,← pow_mul,show 2*((p-1)/2)=p-1 by omega]
  exact ZMod.pow_card_sub_one_eq_one rootNZ

def canonicalRoot (p : Nat) [Fact (Nat.Prime p)] (root : ZMod p) : Nat :=
  min root.val (p-root.val)

theorem canonical_cast_eq_or_neg (p : Nat) [Fact (Nat.Prime p)] (root : ZMod p) :
    (canonicalRoot p root:ZMod p)=root ∨ (canonicalRoot p root:ZMod p) = -root := by
  have under : root.val ≤ p := (ZMod.val_lt root).le
  by_cases smaller : root.val ≤ p-root.val
  · left
    simp only [canonicalRoot,min_eq_left smaller,ZMod.natCast_zmod_val]
  · right
    rw [canonicalRoot,min_eq_right (by omega),Nat.cast_sub under,ZMod.natCast_self,
      ZMod.natCast_zmod_val,zero_sub]

theorem canonical_root_square (p : Nat) [Fact (Nat.Prime p)] (root value : ZMod p)
    (verified : root^2=value) : (canonicalRoot p root:ZMod p)^2=value := by
  obtain same | opposite := canonical_cast_eq_or_neg p root
  · rw [same,verified]
  · rw [opposite,neg_sq,verified]

theorem canonical_root_range (p : Nat) [Fact (Nat.Prime p)] (root : ZMod p) :
    canonicalRoot p root < p :=
  (Nat.min_le_left _ _).trans_lt (ZMod.val_lt root)

end Cryptopals.SEATonelliSource59
