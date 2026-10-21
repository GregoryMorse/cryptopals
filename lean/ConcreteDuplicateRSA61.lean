import ConcreteDuplicateRSA61P
import ConcreteDuplicateRSA61Q

set_option autoImplicit false

/-! The exact Challenge 61 replacement RSA key, with no assumed local
discrete logs or primality claims. The two large modular powers are checked
by Lean's kernel in separate modules to retain the 2 GiB compilation cap. -/
namespace Cryptopals.ConcreteDuplicateRSA61

open ConcreteDuplicateRSA61Inputs

theorem replacement_modulus_matches_host :
    p * q =
      72550503620499577397224350348635430442873308963504652262102670498864221918797 := by
  decide

theorem replacement_exponent_coprime_period :
    exponent.Coprime (Nat.lcm (p - 1) (q - 1)) := by
  decide +kernel

theorem copied_signature_verifies :
    signature ^ exponent % (p * q) = message := by
  exact DuplicateSignatureRSA.duplicate_rsa_public_key_verifies
    p q signature message exponent residueP residueQ
    p_q_coprime
    ConcreteDuplicateRSA61P.signature_period
    ConcreteDuplicateRSA61Q.signature_period
    exponent_matches_p exponent_matches_q
    ConcreteDuplicateRSA61P.signature_local_log
    ConcreteDuplicateRSA61Q.signature_local_log
    message_below_modulus

theorem replacement_private_key_roundtrip :
    (message ^ exponent) ^ privateExponent % (p * q) = message := by
  exact DuplicateSignatureRSA.duplicate_rsa_private_key_roundtrip
    p q message exponent privateExponent p_q_coprime
    ConcreteDuplicateRSA61P.message_period
    ConcreteDuplicateRSA61Q.message_period
    private_inverse_mod_lcm message_below_modulus

theorem public_key_is_different : exponent ≠ 3 := by decide

end Cryptopals.ConcreteDuplicateRSA61
