import RSACrtManual
import IntegerNewtonBroadcast
import GroupEntry
import EuclidInverseWork

set_option autoImplicit false

/-! Complete manual prime-input RSA and three-recipient reconstruction.
The positive exponent representative also handles zero field elements;
reducing blindly to zero would lose them. Byte width is retained exactly,
including empty inputs and arbitrarily many leading zero bytes. -/
namespace Cryptopals.RSAEntry
open FixedXor ModularArithmetic

def privateExponent (p q exponent : Nat) : Nat :=
  (RSA.inverse exponent ((p - 1) * (q - 1))).toNat

def fromPrimes (p q exponent : Nat) : Option Nat :=
  if p ≠ q ∧ 2 ≤ p ∧ 2 ≤ q ∧ Nat.gcd exponent ((p - 1) * (q - 1)) = 1 then
    some (privateExponent p q exponent) else none

theorem from_primes_complete (p q exponent : Nat) (hp : p.Prime) (hq : q.Prime)
    (distinct : p ≠ q) (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    fromPrimes p q exponent = some (privateExponent p q exponent) := by
  exact ite_eq_left ⟨distinct, hp.two_le, hq.two_le, coprime⟩

theorem bad_key_guard_rejected (p q exponent : Nat)
    (invalid : p = q ∨ p < 2 ∨ q < 2 ∨ Nat.gcd exponent ((p - 1) * (q - 1)) ≠ 1) :
    fromPrimes p q exponent = none := by
  unfold fromPrimes
  apply ite_eq_right
  omega

def positiveExponent (prime exponent : Nat) : Nat := 1 + (exponent - 1) % (prime - 1)

theorem positive_reduction_exact (prime ciphertext exponent : Nat)
    (hp : prime.Prime) (positive : 0 < exponent) :
    powMod ciphertext (positiveExponent prime exponent) prime = powMod ciphertext exponent prime := by
  let rest := (exponent - 1) % (prime - 1)
  let quotient := (exponent - 1) / (prime - 1)
  have form : exponent = rest + (1 + quotient * (prime - 1)) := by
    have division := Nat.mod_add_div (exponent - 1) (prime - 1)
    dsimp only [rest, quotient]
    rw [Nat.mul_comm (prime - 1)] at division
    omega
  change powMod ciphertext (1 + rest) prime = _
  calc
    _ = powMod ciphertext rest prime * (ciphertext % prime) % prime := by
      rw [Nat.add_comm 1 rest, power_add, powMod_eq ciphertext 1 prime, pow_one]
    _ = powMod ciphertext rest prime * powMod ciphertext (1 + quotient * (prime - 1)) prime % prime := by
      rw [RSA.prime_period prime ciphertext quotient hp]
    _ = powMod ciphertext exponent prime := by rw [← power_add, ← form]

theorem positive_reduction_bounds (prime exponent : Nat) (hp : prime.Prime) :
    0 < positiveExponent prime exponent ∧ positiveExponent prime exponent ≤ prime - 1 := by
  have remainder := Nat.mod_lt (exponent - 1) (by have := hp.two_le; omega : 0 < prime - 1)
  unfold positiveExponent
  omega

def privateTransform (p q exponent ciphertext : Nat) : Nat :=
  if exponent = 0 then powMod ciphertext 0 (p * q) else
    (RSACrtManual.recombine p q (RSABroadcast.inverseNat q p)
      (powMod ciphertext (positiveExponent p exponent) p)
      (powMod ciphertext (positiveExponent q exponent) q)).toNat

theorem private_transform_exact (p q exponent ciphertext : Nat)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q) :
    privateTransform p q exponent ciphertext = powMod ciphertext exponent (p * q) := by
  by_cases zero : exponent = 0
  · simp only [privateTransform, zero, ↓reduceIte]
  · have coprime : p.Coprime q := (hp.coprime_iff_not_dvd).2
        (fun divides => distinct ((Nat.prime_dvd_prime_iff_eq hp hq).1 divides))
    have positive : 0 < p * q := Nat.mul_pos hp.pos hq.pos
    have inverse := RSABroadcast.inverse_nat_correct q p hp.one_lt coprime.symm
    have inverseInt : ((q : Int) * (RSABroadcast.inverseNat q p : Int)) % (p : Int) = 1 := by
      exact_mod_cast inverse
    have left : powMod ciphertext (positiveExponent p exponent) p % p =
        powMod ciphertext exponent (p * q) % p := by
      rw [Nat.mod_eq_of_lt (powMod_bound _ _ _ hp.pos), positive_reduction_exact p ciphertext exponent hp (by omega)]
      simp only [powMod_eq]
      rw [Nat.mod_mod_of_dvd _ (Nat.dvd_mul_right p q)]
    have right : powMod ciphertext (positiveExponent q exponent) q % q =
        powMod ciphertext exponent (p * q) % q := by
      rw [Nat.mod_eq_of_lt (powMod_bound _ _ _ hq.pos), positive_reduction_exact q ciphertext exponent hq (by omega)]
      simp only [powMod_eq]
      rw [Nat.mod_mod_of_dvd _ (Nat.dvd_mul_left q p)]
    rw [privateTransform, ite_eq_right zero]
    exact RSACrtManual.recombine_unique p q (RSABroadcast.inverseNat q p)
      (powMod ciphertext (positiveExponent p exponent) p)
      (powMod ciphertext (positiveExponent q exponent) q)
      (powMod ciphertext exponent (p * q)) hp.pos hq.pos coprime
      (powMod_bound _ _ _ hq.pos) (powMod_bound _ _ _ positive) inverseInt left right

theorem computed_roundtrip (p q exponent message : Nat) (hp : p.Prime) (hq : q.Prime)
    (distinct : p ≠ q) (inside : message < p * q)
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    privateTransform p q (privateExponent p q exponent) (powMod message exponent (p * q)) = message := by
  rw [private_transform_exact p q _ _ hp hq distinct]
  exact RSA.computed_rsa_roundtrip p q exponent message hp hq distinct inside coprime

def fixedBytes : Nat → Nat → List Byte
  | 0, _ => []
  | width + 1, value => fixedBytes width (value / 256) ++ [BitVec.ofNat 8 value]

theorem fixed_bytes_length (width value : Nat) : (fixedBytes width value).length = width := by
  induction width generalizing value with
  | zero => rfl
  | succ width ih => simp [fixedBytes, ih]

theorem fixed_bytes_decode (data : List Byte) : fixedBytes data.length (SRP.decodeInteger data) = data := by
  induction data using List.reverseRecOn with
  | nil => rfl
  | append_singleton rest byte ih =>
    have bound : byte.toNat < 256 := byte.toFin.isLt
    have quotient : (256 * SRP.decodeInteger rest + byte.toNat) / 256 = SRP.decodeInteger rest := by omega
    have digit : (BitVec.ofNat 8 (256 * SRP.decodeInteger rest + byte.toNat) : Byte) = byte := by
      apply BitVec.eq_of_toNat_eq
      simp only [BitVec.toNat_ofNat]
      change (256 * SRP.decodeInteger rest + byte.toNat) % 256 = byte.toNat
      omega
    simp only [List.length_append, List.length_singleton, fixedBytes, SRP.decodeInteger_append_digit,
      quotient, ih, digit]

structure Ciphertext where
  value : Nat
  width : Nat

def encryptBytes (modulus exponent : Nat) (data : List Byte) : Ciphertext :=
  ⟨powMod (SRP.decodeInteger data) exponent modulus, data.length⟩

def decryptBytes (p q exponent : Nat) (ciphertext : Ciphertext) : List Byte :=
  fixedBytes ciphertext.width (privateTransform p q exponent ciphertext.value)

theorem complete_byte_roundtrip (p q exponent : Nat) (data : List Byte)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (inside : SRP.decodeInteger data < p * q)
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    decryptBytes p q (privateExponent p q exponent) (encryptBytes (p * q) exponent data) = data := by
  dsimp only [decryptBytes, encryptBytes]
  rw [computed_roundtrip p q exponent _ hp hq distinct inside coprime, fixed_bytes_decode]

def broadcast (n0 n1 n2 c0 c1 c2 : Nat) : Option Nat :=
  if 1 < n0 ∧ 1 < n1 ∧ 1 < n2 ∧ Nat.Coprime n0 n1 ∧ Nat.Coprime n0 n2 ∧ Nat.Coprime n1 n2 then
    let combined := RSABroadcast.crt n0 n1 n2 c0 c1 c2
    let root := (IntegerNewtonRoot.compute combined 3).value
    if root ^ 3 = combined then some root else none
  else none

theorem broadcast_complete (n0 n1 n2 message : Nat) (large0 : 1 < n0) (large1 : 1 < n1) (large2 : 1 < n2)
    (cop01 : Nat.Coprime n0 n1) (cop02 : Nat.Coprime n0 n2) (cop12 : Nat.Coprime n1 n2)
    (bound0 : message < n0) (bound1 : message < n1) (bound2 : message < n2) :
    broadcast n0 n1 n2 (powMod message 3 n0) (powMod message 3 n1) (powMod message 3 n2) = some message := by
  have combined : RSABroadcast.crt n0 n1 n2 (powMod message 3 n0) (powMod message 3 n1) (powMod message 3 n2) = message^3 := by
    simp only [powMod_eq]
    exact RSABroadcast.reconstruct n0 n1 n2 (message^3) large0 large1 large2 cop01 cop02 cop12
      (RSABroadcast.message_cube_bounded message n0 n1 n2 bound0 bound1 bound2)
  have root := IntegerNewtonBroadcast.recover_broadcast_newton n0 n1 n2 message
    large0 large1 large2 cop01 cop02 cop12 bound0 bound1 bound2
  rw [broadcast, ite_eq_left ⟨large0, large1, large2, cop01, cop02, cop12⟩]
  dsimp only
  rw [root, combined, ite_eq_left rfl]

theorem broadcast_returned_cube (n0 n1 n2 c0 c1 c2 root : Nat)
    (found : broadcast n0 n1 n2 c0 c1 c2 = some root) :
    root^3 = RSABroadcast.crt n0 n1 n2 c0 c1 c2 := by
  unfold broadcast at found
  split at found
  · dsimp only at found
    split at found
    · rename_i exactCube
      have same := Option.some.inj found
      rw [← same]
      exact exactCube
    · contradiction
  · contradiction

theorem newton_finite_rounds (value : Nat) :
    (IntegerNewtonRoot.compute value 3).rounds ≤ IntegerNewtonRoot.initial value 3 + 1 := by
  unfold IntegerNewtonRoot.compute
  split
  · simp
  · split
    · simp
    · exact IntegerNewtonRoot.iterate_rounds value 3 (IntegerNewtonRoot.initial value 3)

def broadcastBytes (n0 n1 n2 : Nat) (c0 c1 c2 : Ciphertext) : Option (List Byte) :=
  if c0.width = c1.width ∧ c0.width = c2.width then
    (broadcast n0 n1 n2 c0.value c1.value c2.value).map (fixedBytes c0.width)
  else none

theorem broadcast_bytes_complete (n0 n1 n2 : Nat) (data : List Byte)
    (large0 : 1 < n0) (large1 : 1 < n1) (large2 : 1 < n2)
    (cop01 : Nat.Coprime n0 n1) (cop02 : Nat.Coprime n0 n2) (cop12 : Nat.Coprime n1 n2)
    (bound0 : SRP.decodeInteger data < n0) (bound1 : SRP.decodeInteger data < n1)
    (bound2 : SRP.decodeInteger data < n2) :
    broadcastBytes n0 n1 n2 (encryptBytes n0 3 data) (encryptBytes n1 3 data)
      (encryptBytes n2 3 data) = some data := by
  dsimp only [broadcastBytes, encryptBytes]
  rw [ite_eq_left ⟨rfl, rfl⟩,
    broadcast_complete n0 n1 n2 _ large0 large1 large2 cop01 cop02 cop12 bound0 bound1 bound2,
    Option.map_some, fixed_bytes_decode]

theorem broadcast_width_rejected (n0 n1 n2 : Nat) (c0 c1 c2 : Ciphertext)
    (inconsistent : ¬(c0.width = c1.width ∧ c0.width = c2.width)) :
    broadcastBytes n0 n1 n2 c0 c1 c2 = none := ite_eq_right inconsistent

def Bad39Det (p q exponent : Nat) (data : List Byte) : Prop :=
  fromPrimes p q exponent ≠ some (privateExponent p q exponent) ∨
  decryptBytes p q (privateExponent p q exponent) (encryptBytes (p * q) exponent data) ≠ data ∨
  (decryptBytes p q (privateExponent p q exponent) (encryptBytes (p * q) exponent data)).length ≠ data.length

theorem no_bad_39_det (p q exponent : Nat) (data : List Byte) (hp : p.Prime) (hq : q.Prime)
    (distinct : p ≠ q) (inside : SRP.decodeInteger data < p * q)
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) : ¬Bad39Det p q exponent data := by
  have exactBytes := complete_byte_roundtrip p q exponent data hp hq distinct inside coprime
  rintro (noKey | wrong | width)
  · exact noKey (from_primes_complete p q exponent hp hq distinct coprime)
  · exact wrong exactBytes
  · exact width (congrArg List.length exactBytes)

def Bad40 (n0 n1 n2 : Nat) (data : List Byte) : Prop :=
  broadcastBytes n0 n1 n2 (encryptBytes n0 3 data) (encryptBytes n1 3 data) (encryptBytes n2 3 data) ≠ some data ∨
  ¬(IntegerNewtonRoot.compute (RSABroadcast.crt n0 n1 n2
    (powMod (SRP.decodeInteger data) 3 n0) (powMod (SRP.decodeInteger data) 3 n1)
    (powMod (SRP.decodeInteger data) 3 n2)) 3).rounds ≤
      IntegerNewtonRoot.initial (RSABroadcast.crt n0 n1 n2
        (powMod (SRP.decodeInteger data) 3 n0) (powMod (SRP.decodeInteger data) 3 n1)
        (powMod (SRP.decodeInteger data) 3 n2)) 3 + 1

theorem no_bad_40 (n0 n1 n2 : Nat) (data : List Byte)
    (large0 : 1 < n0) (large1 : 1 < n1) (large2 : 1 < n2)
    (cop01 : Nat.Coprime n0 n1) (cop02 : Nat.Coprime n0 n2) (cop12 : Nat.Coprime n1 n2)
    (bound0 : SRP.decodeInteger data < n0) (bound1 : SRP.decodeInteger data < n1)
    (bound2 : SRP.decodeInteger data < n2) : ¬Bad40 n0 n1 n2 data := by
  rintro (wrongOrNone | work)
  · exact wrongOrNone (broadcast_bytes_complete n0 n1 n2 data large0 large1 large2 cop01 cop02 cop12 bound0 bound1 bound2)
  · exact work (newton_finite_rounds _)

end Cryptopals.RSAEntry
