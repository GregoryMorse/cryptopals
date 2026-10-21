import Mathlib.Data.ZMod.Basic
import Mathlib.Data.Nat.ModEq
import Mathlib.Algebra.Group.Basic

set_option autoImplicit false

/-! Challenge 61's RSA duplicate key uses discrete logs in two prime
fields and a generalized CRT exponent. These theorems isolate the exact
postconditions needed from the finite Pohlig–Hellman runs. -/
namespace Cryptopals.DuplicateSignatureRSA

theorem local_exponent_transfer {M : Type*} [Monoid M]
    (signature message : M) (period exponent residue : Nat)
    (periodLaw : signature ^ period = 1)
    (residueLaw : exponent % period = residue % period)
    (localLog : signature ^ residue = message) :
    signature ^ exponent = message := by
  calc
    signature ^ exponent = signature ^ (exponent % period) :=
      pow_eq_pow_mod exponent periodLaw
    _ = signature ^ (residue % period) := by rw [residueLaw]
    _ = signature ^ residue := (pow_eq_pow_mod residue periodLaw).symm
    _ = message := localLog

/-- The two local logarithms and their CRT-compatible exponent give a
valid public RSA key on the product modulus. The primality and primitive
root checks that establish the two period laws remain explicit inputs. -/
theorem duplicate_rsa_public_key_verifies
    (p q signature message exponent residueP residueQ : Nat)
    (coprime : p.Coprime q)
    (periodP : (signature : ZMod p) ^ (p - 1) = 1)
    (periodQ : (signature : ZMod q) ^ (q - 1) = 1)
    (exponentP : exponent % (p - 1) = residueP % (p - 1))
    (exponentQ : exponent % (q - 1) = residueQ % (q - 1))
    (localP : (signature : ZMod p) ^ residueP = (message : ZMod p))
    (localQ : (signature : ZMod q) ^ residueQ = (message : ZMod q))
    (messageBound : message < p * q) :
    signature ^ exponent % (p * q) = message := by
  have inP : (signature : ZMod p) ^ exponent = (message : ZMod p) :=
    local_exponent_transfer (signature : ZMod p) (message : ZMod p)
      (p - 1) exponent residueP periodP exponentP localP
  have inQ : (signature : ZMod q) ^ exponent = (message : ZMod q) :=
    local_exponent_transfer (signature : ZMod q) (message : ZMod q)
      (q - 1) exponent residueQ periodQ exponentQ localQ
  have modP : signature ^ exponent ≡ message [MOD p] :=
    (ZMod.natCast_eq_natCast_iff _ _ p).mp (by simpa using inP)
  have modQ : signature ^ exponent ≡ message [MOD q] :=
    (ZMod.natCast_eq_natCast_iff _ _ q).mp (by simpa using inQ)
  have combined : signature ^ exponent ≡ message [MOD p * q] :=
    (Nat.modEq_and_modEq_iff_modEq_mul coprime).mp ⟨modP, modQ⟩
  simpa [Nat.ModEq, Nat.mod_eq_of_lt messageBound] using combined

/-- The private exponent computed modulo the Carmichael period works in
both prime fields. The local period laws hold for nonzero field elements;
the host's copied message/signature is checked primitive at each prime. -/
theorem duplicate_rsa_private_key_roundtrip
    (p q message exponent privateExponent : Nat)
    (coprime : p.Coprime q)
    (periodP : (message : ZMod p) ^ (p - 1) = 1)
    (periodQ : (message : ZMod q) ^ (q - 1) = 1)
    (inverseLaw : exponent * privateExponent % Nat.lcm (p - 1) (q - 1) =
      1 % Nat.lcm (p - 1) (q - 1))
    (messageBound : message < p * q) :
    (message ^ exponent) ^ privateExponent % (p * q) = message := by
  have exponentP : exponent * privateExponent % (p - 1) = 1 % (p - 1) := by
    calc
      exponent * privateExponent % (p - 1) =
          (exponent * privateExponent % Nat.lcm (p - 1) (q - 1)) %
            (p - 1) :=
        (Nat.mod_mod_of_dvd _ (Nat.dvd_lcm_left _ _)).symm
      _ = 1 % (p - 1) := by rw [inverseLaw, Nat.mod_mod_of_dvd _ (Nat.dvd_lcm_left _ _)]
  have exponentQ : exponent * privateExponent % (q - 1) = 1 % (q - 1) := by
    calc
      exponent * privateExponent % (q - 1) =
          (exponent * privateExponent % Nat.lcm (p - 1) (q - 1)) %
            (q - 1) :=
        (Nat.mod_mod_of_dvd _ (Nat.dvd_lcm_right _ _)).symm
      _ = 1 % (q - 1) := by rw [inverseLaw, Nat.mod_mod_of_dvd _ (Nat.dvd_lcm_right _ _)]
  have inP : (message : ZMod p) ^ (exponent * privateExponent) =
      (message : ZMod p) := by
    apply local_exponent_transfer (message : ZMod p) (message : ZMod p)
      (p - 1) (exponent * privateExponent) 1 periodP exponentP
    simp
  have inQ : (message : ZMod q) ^ (exponent * privateExponent) =
      (message : ZMod q) := by
    apply local_exponent_transfer (message : ZMod q) (message : ZMod q)
      (q - 1) (exponent * privateExponent) 1 periodQ exponentQ
    simp
  have modP : message ^ (exponent * privateExponent) ≡ message [MOD p] :=
    (ZMod.natCast_eq_natCast_iff _ _ p).mp (by simpa using inP)
  have modQ : message ^ (exponent * privateExponent) ≡ message [MOD q] :=
    (ZMod.natCast_eq_natCast_iff _ _ q).mp (by simpa using inQ)
  have combined : message ^ (exponent * privateExponent) ≡ message [MOD p * q] :=
    (Nat.modEq_and_modEq_iff_modEq_mul coprime).mp ⟨modP, modQ⟩
  simpa only [pow_mul, Nat.ModEq, Nat.mod_eq_of_lt messageBound] using combined

end Cryptopals.DuplicateSignatureRSA
