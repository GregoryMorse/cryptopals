import SEAElkiesParentJRawWork
import SEAFieldInverseWork

set_option autoImplicit false
set_option Elab.async false

/-! The actual manual inverse followed by the raw j numerator. An inverse
is computed and priced, never supplied as a success or arithmetic oracle.
Input-derived bounds include complete inverse rejection and the unreduced
numerator before normalization. -/
namespace Cryptopals.SEAElkiesParentJInverseWork

structure Report where
  value : Option Int
  work : Nat

def compute (csharp : Bool) (p : Nat) (a denominator : Int) : Report :=
  let inverse := SEAFieldInverseWork.compute csharp p denominator
  match inverse.value with
  | none => ⟨none,inverse.work+2⟩
  | some value =>
      let result := SEAElkiesParentJRawWork.compute csharp p a value
      ⟨some result.value,inverse.work+result.work+4⟩

def budget (p parameterBits denominatorBits : Nat) : Nat :=
  SEAFieldInverseWork.budget p denominatorBits+SEAElkiesParentJRawWork.budget p parameterBits p.size+4

theorem complete_cost (csharp : Bool) (p parameterBits denominatorBits : Nat) (a denominator : Int)
    (ha : a.natAbs.size ≤ parameterBits) (hd : denominator.natAbs.size ≤ denominatorBits) :
    (compute csharp p a denominator).work ≤ budget p parameterBits denominatorBits := by
  have before := SEAFieldInverseWork.complete_cost csharp p denominatorBits denominator hd
  unfold compute
  dsimp only
  cases found : (SEAFieldInverseWork.compute csharp p denominator).value with
  | none => dsimp only; unfold budget; omega
  | some inverse =>
      have valid := SEAFieldInverseWork.returned_canonical csharp p denominator inverse found
      have bits := SEAFieldInverseWork.returned_bits csharp p denominator inverse found
      have after := SEAElkiesParentJRawWork.complete_cost csharp p (by omega) a inverse parameterBits p.size ha bits
      dsimp only
      unfold budget
      omega

theorem returned_inverse (csharp : Bool) (p : Nat) (a denominator result : Int)
    (returned : (compute csharp p a denominator).value=some result) :
    ∃ inverse, (SEAFieldInverseWork.compute csharp p denominator).value=some inverse ∧
      (SEAElkiesParentJRawWork.compute csharp p a inverse).value=result := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · rename_i inverse found
    exact ⟨inverse,found,Option.some.inj returned⟩

theorem prime_nonzero_succeeds (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a denominator : Int)
    (nonzero : (denominator : ZMod p)≠0) : ∃ result, (compute csharp p a denominator).value=some result := by
  obtain ⟨inverse,found,_⟩ := SEAFieldInverseWork.prime_success csharp p denominator nonzero
  exact ⟨(SEAElkiesParentJRawWork.compute csharp p a inverse).value,by simp only [compute,found]⟩

theorem returned_canonical (csharp : Bool) (p : Nat) (a denominator result : Int)
    (returned : (compute csharp p a denominator).value=some result) : 1 < p ∧ 0 ≤ result ∧ result < (p : Int) := by
  obtain ⟨inverse,found,equal⟩ := returned_inverse csharp p a denominator result returned
  have valid := SEAFieldInverseWork.returned_canonical csharp p denominator inverse found
  rw [← equal]
  exact ⟨valid.1,SEAElkiesParentJRawWork.canonical csharp p (by omega) a inverse⟩

theorem returned_field (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a denominator result : Int)
    (returned : (compute csharp p a denominator).value=some result) :
    (result : ZMod p)=6912*(a : ZMod p)^3/(denominator : ZMod p) := by
  obtain ⟨inverse,found,equal⟩ := returned_inverse csharp p a denominator result returned
  rw [← equal,SEAElkiesParentJRawWork.field_value,
    SEAFieldInverseWork.returned_field_inverse csharp p denominator inverse found,div_eq_mul_inv]

end Cryptopals.SEAElkiesParentJInverseWork
