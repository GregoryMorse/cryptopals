import RSA61ManualPrivateCorrect

set_option autoImplicit false
set_option Elab.async false

/-! A supplied canonical modular inverse witness is exactly the integer
returned by the handwritten extended-Euclid program. The witness law
is checked independently; the program's returned value is not assumed. -/
namespace Cryptopals.ManualInverseWitness

open Cryptopals.SubgroupArithmetic57
open Cryptopals.RSA61ManualPrivateCorrect

theorem exact_result (value modulus candidate : Nat)
    (modulusLarge : 1 < modulus)
    (coprime : value.Coprime modulus)
    (candidateBound : candidate < modulus)
    (candidateLaw : value * candidate % modulus = 1 % modulus) :
    inverse value modulus = some (candidate : Int) := by
  obtain ⟨answer, found, law⟩ :=
    inverse_correct value modulus modulusLarge coprime
  have canonical := inverse_output_canonical value modulus answer modulusLarge found
  have answerBound : answer.toNat < modulus := by
    exact_mod_cast (show (answer.toNat : Int) < (modulus : Int) by
      simpa only [Int.toNat_of_nonneg canonical.1] using canonical.2)
  have answerLaw : value * answer.toNat ≡ 1 [MOD modulus] :=
    (ZMod.natCast_eq_natCast_iff _ _ _).mp (by
      simpa only [Nat.cast_mul, Nat.cast_one,
        ZMod.natCast_toNat _ canonical.1] using law)
  have candidateMod : value * candidate ≡ 1 [MOD modulus] := candidateLaw
  have sameMod : answer.toNat ≡ candidate [MOD modulus] :=
    Nat.ModEq.cancel_left_of_coprime
      (by simpa only [Nat.gcd_comm] using coprime)
      (answerLaw.trans candidateMod.symm)
  have sameNat : answer.toNat = candidate := by
    simpa only [Nat.ModEq, Nat.mod_eq_of_lt answerBound,
      Nat.mod_eq_of_lt candidateBound] using sameMod
  have sameInt : answer = (candidate : Int) := by
    have cast : (answer.toNat : Int) = answer :=
      Int.toNat_of_nonneg canonical.1
    exact cast.symm.trans (congrArg (fun n : Nat => (n : Int)) sameNat)
  simpa only [sameInt] using found

end Cryptopals.ManualInverseWitness