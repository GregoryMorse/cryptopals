import GeneratedRSA61CrossCrt
import GeneratedRSA61PrimeSeparation
import RSAUnitPowerReadout61
import CRTPrimitiveInverse61
import Mathlib.Data.Nat.ModEq

set_option autoImplicit false
set_option Elab.async false

/-! Read the selected RSA public exponent against the two admitted
prime moduli and combine the congruences at their product. -/
namespace Cryptopals.GeneratedRSA61SelectedReadout

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61CrossCrt
open GeneratedRSA61PrimeSeparation
open ConcreteDuplicateRSA61Inputs (signature message)
open ModularArithmetic

theorem selected_signature_mod_product :
    ∃ (pairP pairQ : Nat × Nat) (exponent : Nat),
      firstP = some pairP ∧ firstQ = some pairQ ∧
      powMod signature exponent
        (candidate baseP pairP * candidate baseQ pairQ) =
        message % (candidate baseP pairP * candidate baseQ pairQ) ∧
      exponent.Coprime ((candidate baseP pairP - 1).lcm
        (candidate baseQ pairQ - 1)) ∧ exponent ≠ 3 ∧
      exponent < (candidate baseP pairP - 1).lcm
        (candidate baseQ pairQ - 1) := by
  obtain ⟨pairP, pairQ, leftBase, leftTarget, rightBase, rightTarget,
    leftExponent, rightExponent, output, foundP, foundQ,
    leftBaseValue, leftTargetValue, rightBaseValue, rightTargetValue,
    leftOrder, rightOrder, leftTargetOrder, rightTargetOrder,
    leftPower, rightPower,
    _, _, _, canonical, leftCongruence, rightCongruence, _, _⟩ :=
      selected_cross_crt_returns
  let p := candidate baseP pairP
  let q := candidate baseQ pairQ
  have pPrime := admitted_prime baseP pairP 5 (firstP_sound pairP foundP)
  have qPrime := admitted_prime baseQ pairQ 2 (firstQ_sound pairQ foundQ)
  have : NeZero p := ⟨pPrime.ne_zero⟩
  have pReadout := RSAUnitPowerReadout61.local_power_readout
    p signature message (p - 1) leftExponent.val
    leftBase leftTarget output leftBaseValue leftTargetValue
    leftOrder leftPower canonical.2.1 leftCongruence
  have : NeZero q := ⟨qPrime.ne_zero⟩
  have qReadout := RSAUnitPowerReadout61.local_power_readout
    q signature message (q - 1) rightExponent.val
    rightBase rightTarget output rightBaseValue rightTargetValue
    rightOrder rightPower canonical.2.1 rightCongruence
  have pCongruence : signature ^ output.toNat ≡ message [MOD p] := by
    change signature ^ output.toNat % p = message % p
    simpa only [powMod_eq] using pReadout
  have notThree : output.toNat ≠ 3 := by
    intro equal
    have old : powMod signature 3 p = message % p := by
      simpa only [equal] using pReadout
    exact (admitted_excludes_old_exponent baseP pairP 5
      (firstP_sound pairP foundP)) old
  have qCongruence : signature ^ output.toNat ≡ message [MOD q] := by
    change signature ^ output.toNat % q = message % q
    simpa only [powMod_eq] using qReadout
  have different := selected_primes_distinct pairP pairQ foundP foundQ
  have coprime : p.Coprime q :=
    pPrime.coprime_iff_not_dvd.mpr (fun divides =>
      different ((Nat.prime_dvd_prime_iff_eq pPrime qPrime).mp divides))
  have combined := (Nat.modEq_and_modEq_iff_modEq_mul coprime).mp
    ⟨pCongruence, qCongruence⟩
  have localCoprimeP := PrimitiveExponentCompatibility61.exponent_coprime
    leftBase leftTarget (p - 1) leftExponent.val
    (Nat.sub_pos_of_lt pPrime.one_lt) leftOrder leftTargetOrder leftPower
  have localCoprimeQ := PrimitiveExponentCompatibility61.exponent_coprime
    rightBase rightTarget (q - 1) rightExponent.val
    (Nat.sub_pos_of_lt qPrime.one_lt) rightOrder rightTargetOrder rightPower
  have combinedCoprime := CRTPrimitiveInverse61.combined_coprime
    (p - 1) (q - 1) leftExponent.val rightExponent.val output
    canonical.2.1 localCoprimeP localCoprimeQ
    leftCongruence rightCongruence
  have outputBound : output.toNat <
      (candidate baseP pairP - 1).lcm (candidate baseQ pairQ - 1) := by
    have nonnegative : (output.toNat : Int) = output :=
      Int.toNat_of_nonneg canonical.2.1
    exact_mod_cast (show (output.toNat : Int) <
      ((candidate baseP pairP - 1).lcm (candidate baseQ pairQ - 1) : Int) by
        simpa only [nonnegative] using canonical.2.2)
  refine ⟨pairP, pairQ, output.toNat, foundP, foundQ, ?_,
    combinedCoprime, notThree, outputBound⟩
  simpa only [powMod_eq, Nat.ModEq] using combined

end Cryptopals.GeneratedRSA61SelectedReadout
