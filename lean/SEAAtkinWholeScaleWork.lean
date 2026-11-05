import SEAFieldInverseWork
import SEAAtkinMatrixWork

set_option autoImplicit false
set_option Elab.async false

/-! The all-roots program computes j/(j-1728) with a fresh manual
inverse. Its signed subtraction and unreduced product are both priced;
the inverse is not supplied by a successful target certificate. -/
namespace Cryptopals.SEAAtkinWholeScaleWork

open SchoofCrtStepWork SEAFieldScalarWork

structure Report where
  value : Option Int
  work : Nat

def denominatorBits (p : Nat) : Nat := p.size+12

def compute (host : Bool) (p : Nat) (j : Int) : Report :=
  let inverse := SEAFieldInverseWork.compute host p (j-1728)
  match inverse.value with
  | none => ⟨none,charge j 1728+inverse.work+2⟩
  | some value => ⟨some (normalize host p (j*value)),charge j 1728+inverse.work+
      charge j value+normalizeCost host p (j*value)+5⟩

def budget (p : Nat) : Nat := (2*denominatorBits p+1)^2+
  SEAFieldInverseWork.budget p (denominatorBits p)+(2*p.size+1)^2+normalizeBudget p (2*p.size)+5

attribute [local irreducible] SEAFieldInverseWork.compute SEAFieldInverseWork.budget

theorem denominator_bits (p : Nat) (j : Int) (bounded : j.natAbs.size≤p.size) :
    (j-1728).natAbs.size≤denominatorBits p := by
  have summed := sum_bits j (-1728) (p.size+11) (by omega) (by change 11≤p.size+11; omega)
  simpa only [sub_eq_add_neg,denominatorBits] using summed

theorem complete_cost (host : Bool) (p : Nat) (j : Int) (bounded : j.natAbs.size≤p.size) :
    (compute host p j).work≤budget p := by
  have first := charge_bound j 1728 (denominatorBits p) (by unfold denominatorBits; omega)
    (by change 11≤denominatorBits p; unfold denominatorBits; omega)
  have inverted := SEAFieldInverseWork.complete_cost host p (denominatorBits p) (j-1728) (denominator_bits p j bounded)
  unfold compute
  dsimp only
  cases found : (SEAFieldInverseWork.compute host p (j-1728)).value with
  | none => dsimp only; unfold budget; omega
  | some inverse =>
      have range := SEAFieldInverseWork.returned_canonical host p (j-1728) inverse found
      have bits := SEAFieldInverseWork.returned_bits host p (j-1728) inverse found
      have product := signed_product_bits j inverse p.size p.size bounded bits
      have multiplied := charge_bound j inverse p.size bounded bits
      have normalized := normalize_complete_cost host p (2*p.size) (by omega) (j*inverse) (by omega)
      dsimp only
      unfold budget
      omega

theorem returned_inverse (host : Bool) (p : Nat) (j result : Int)
    (returned : (compute host p j).value=some result) :
    ∃ inverse,(SEAFieldInverseWork.compute host p (j-1728)).value=some inverse ∧
      normalize host p (j*inverse)=result := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · rename_i inverse found
    exact ⟨inverse,found,Option.some.inj returned⟩

theorem returned_canonical (host : Bool) (p : Nat) (j result : Int)
    (returned : (compute host p j).value=some result) : 0≤result ∧ result<p := by
  obtain ⟨inverse,found,equal⟩ := returned_inverse host p j result returned
  have range := SEAFieldInverseWork.returned_canonical host p (j-1728) inverse found
  rw [←equal]
  exact normalize_canonical host p (by omega) _

theorem returned_field (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (j result : Int)
    (returned : (compute host p j).value=some result) :
    (result : ZMod p)=(j : ZMod p)/((j : ZMod p)-1728) := by
  obtain ⟨inverse,found,equal⟩ := returned_inverse host p j result returned
  rw [←equal,normalize_field host p (Fact.out : Nat.Prime p).pos,Int.cast_mul,
    SEAFieldInverseWork.returned_field_inverse host p (j-1728) inverse found,Int.cast_sub,Int.cast_ofNat,div_eq_mul_inv]

theorem nonzero_succeeds (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (j : Int)
    (regular : (j : ZMod p)≠1728) : ∃ result,(compute host p j).value=some result := by
  have nonzero : ((j-1728 : Int) : ZMod p)≠0 := by
    simpa only [Int.cast_sub,Int.cast_ofNat,sub_ne_zero] using regular
  obtain ⟨inverse,found,_⟩ := SEAFieldInverseWork.prime_success host p (j-1728) nonzero
  exact ⟨normalize host p (j*inverse),by simp only [compute,found]⟩

end Cryptopals.SEAAtkinWholeScaleWork
