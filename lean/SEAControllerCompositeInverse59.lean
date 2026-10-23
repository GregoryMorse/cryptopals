import SEAControllerExactCompletion
import SEAControllerCombinationList

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Manual Euclidean inverses for the composite CRT products in SEA
matching. Primality is unnecessary: coprimality is the exact condition.
These are the same source loops used for prime-field inverses. -/
namespace Cryptopals.SEAControllerCompositeInverse59

open SchoofIntBridge SEAControllerExactCompletion SEAControllerCombinationList SEAControllerFallback

theorem manual_inverse_nat_coprime (modulus value : Nat) (coprime : value.Coprime modulus) :
    ∃ inverse, manualInverseNat modulus value=some inverse ∧
      (value:ZMod modulus)*(inverse:ZMod modulus)=1 := by
  have residueCoprime : (value%modulus).Coprime modulus := by
    change Nat.gcd (value%modulus) modulus=1
    rw [← Nat.gcd_rec]
    exact coprime.symm
  let result := extendedInverseLoop (value%modulus) modulus 1 0
  have gcdOne : result.1=1 := by rw [extendedInverseLoop_gcd]; exact residueCoprime
  have invariant := extendedInverseLoop_mod_invariant modulus (value:ZMod modulus)
    (value%modulus) modulus 1 0 (by simp) (by simp)
  refine ⟨result.2%(modulus:Int),?_,?_⟩
  · simp [manualInverseNat,result,gcdOne]
  · rw [cast_mod,mul_comm]
    simpa only [result,gcdOne,Nat.cast_one] using invariant

def inverse (value modulus : Int) : Int :=
  (manualInverseNat modulus.toNat value.toNat).getD 0

theorem inverse_correct (value modulus : Int) (valuePositive : 0<value) (modulusPositive : 0<modulus)
    (coprime : value.natAbs.Coprime modulus.natAbs) :
    value*inverse value modulus ≡ 1 [ZMOD modulus] := by
  lift value to Nat using le_of_lt valuePositive
  lift modulus to Nat using le_of_lt modulusPositive
  simp only [Int.natAbs_natCast] at coprime
  obtain ⟨computed,returned,law⟩ := manual_inverse_nat_coprime _ _ coprime
  apply (ZMod.intCast_eq_intCast_iff _ _ _).mp
  simpa only [inverse,Int.toNat_natCast,returned,Option.getD_some,Int.cast_mul,Int.cast_natCast,Int.cast_one] using law

theorem valid_group_from_ready (actual : Int) (observations : List Observation) (modulus : Nat)
    (positive : 0<modulus) (ready : PrimeReady observations modulus)
    (retains : ∀ o∈observations, Retains actual o) : ValidGroup actual inverse observations (modulus:Int) := by
  induction observations generalizing modulus with
  | nil => trivial
  | cons o rest ih =>
    obtain ⟨ellPositive,prime,coprime,tail⟩ := ready
    have ellCast : (o.ell.toNat:Int)=o.ell := Int.toNat_of_nonneg (le_of_lt ellPositive)
    have coprimeInt : (modulus:Int).natAbs.Coprime o.ell.natAbs := by
      rw [← ellCast]
      simpa only [Int.natAbs_natCast] using coprime
    refine ⟨ellPositive,coprimeInt,retains o (by simp),
      inverse_correct _ _ (by exact_mod_cast positive) ellPositive coprimeInt,?_⟩
    have next := ih (modulus*o.ell.toNat) (Nat.mul_pos positive (by omega)) tail
      (fun item member => retains item (by simp [member]))
    simpa only [Nat.cast_mul,ellCast] using next

end Cryptopals.SEAControllerCompositeInverse59
