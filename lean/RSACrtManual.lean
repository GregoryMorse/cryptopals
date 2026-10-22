import RSAProductPrime
import Solution5_40

/-!
The signed CRT recombination used by the Python/C# manual private transform.
The caller supplies prime factors and the inverse of q modulo p; the proof
route uses the handwritten modular exponent and arithmetic operations.
-/

namespace Cryptopals.RSACrtManual

open Cryptopals.ModularArithmetic
open Cryptopals.RSABroadcast

def recombine (p q inverse left right : Int) : Int :=
  right + q * (((left - right) * inverse) % p)

theorem recombine_mod_p (p q inverse left right : Int)
    (hInverse : (q * inverse) % p = 1) :
    recombine p q inverse left right % p = left % p := by
  unfold recombine
  have hProduct : (q * (((left - right) * inverse) % p)) % p =
      (left - right) % p := by
    calc
      (q * (((left - right) * inverse) % p)) % p =
          (q * ((left - right) * inverse)) % p := by simp [Int.mul_emod]
      _ = ((q * inverse) * (left - right)) % p := by congr 1; ring
      _ = (left - right) % p := by rw [Int.mul_emod, hInverse]; simp
  rw [Int.add_emod, hProduct, ← Int.add_emod]
  congr 1
  omega

theorem recombine_mod_q (p q inverse left right : Int) :
    recombine p q inverse left right % q = right % q := by
  unfold recombine
  simp [Int.add_emod]

theorem recombine_bound (p q inverse left right : Int)
    (hP : 0 < p) (hQ : 0 < q) (hRight : 0 ≤ right ∧ right < q) :
    0 ≤ recombine p q inverse left right ∧
      recombine p q inverse left right < p * q := by
  let coefficient := ((left - right) * inverse) % p
  have hCoefficient : 0 ≤ coefficient ∧ coefficient < p := by
    exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ hP⟩
  have hMulNonneg : 0 ≤ q * coefficient := Int.mul_nonneg (by omega) hCoefficient.1
  have hMulUpper : q * coefficient ≤ q * (p - 1) :=
    Int.mul_le_mul_of_nonneg_left (by omega) (by omega)
  unfold recombine
  dsimp only [coefficient] at hMulNonneg hMulUpper hCoefficient
  constructor <;> nlinarith

/-- The signed recombination is the unique representative below p*q with the
    two supplied residues. This is the arithmetic of both host CRT routes. -/
theorem recombine_unique (p q inverse left right value : Nat)
    (hP : 0 < p) (hQ : 0 < q) (hCoprime : p.Coprime q)
    (hRight : right < q) (hValue : value < p * q)
    (hInverse : ((q : Int) * (inverse : Int)) % (p : Int) = 1)
    (hLeftResidue : left % p = value % p)
    (hRightResidue : right % q = value % q) :
    (recombine p q inverse left right).toNat = value := by
  let result := recombine (p : Int) (q : Int) (inverse : Int) (left : Int) (right : Int)
  have hBounds := recombine_bound p q inverse left right (by exact_mod_cast hP)
    (by exact_mod_cast hQ) (by exact_mod_cast (show 0 ≤ right ∧ right < q from ⟨Nat.zero_le _, hRight⟩))
  have hResult : result.toNat < p * q := by
    have hCast : ((result.toNat : Nat) : Int) = result := Int.toNat_of_nonneg hBounds.1
    have hBoundI : result < (p * q : Nat) := hBounds.2
    rw [← hCast] at hBoundI
    exact_mod_cast hBoundI
  have hModP : result.toNat % p = value % p := by
    have hRes := recombine_mod_p p q inverse left right hInverse
    have hCast : ((result.toNat : Nat) : Int) = result := Int.toNat_of_nonneg hBounds.1
    change result % (p : Int) = (left : Int) % (p : Int) at hRes
    rw [← hCast] at hRes
    have hNat : result.toNat % p = left % p := by exact_mod_cast hRes
    exact hNat.trans hLeftResidue
  have hModQ : result.toNat % q = value % q := by
    have hRes := recombine_mod_q p q inverse left right
    have hCast : ((result.toNat : Nat) : Int) = result := Int.toNat_of_nonneg hBounds.1
    change result % (q : Int) = (right : Int) % (q : Int) at hRes
    rw [← hCast] at hRes
    have hNat : result.toNat % q = right % q := by exact_mod_cast hRes
    exact hNat.trans hRightResidue
  have hCongruence := (Nat.modEq_and_modEq_iff_modEq_mul hCoprime).mp ⟨hModP, hModQ⟩
  change result.toNat % (p * q) = value % (p * q) at hCongruence
  simpa [Nat.mod_eq_of_lt hResult, Nat.mod_eq_of_lt hValue] using hCongruence

theorem prime_exponent_reduced (p value exponent : Nat)
    (hPrime : p.Prime) (hRemainder : 0 < exponent % (p - 1)) :
    powMod value (exponent % (p - 1)) p = powMod value exponent p := by
  let remainder := exponent % (p - 1)
  let quotient := exponent / (p - 1)
  have hSplit : exponent = remainder + quotient * (p - 1) := by
    simpa only [remainder, quotient, Nat.mul_comm] using
      (Nat.mod_add_div exponent (p - 1)).symm
  have hShape : exponent = (remainder - 1) + (1 + quotient * (p - 1)) := by
    have hRem : 0 < remainder := hRemainder
    omega
  calc
    powMod value remainder p = powMod value ((remainder - 1) + 1) p := by
      congr 1; omega
    _ = powMod value (remainder - 1) p * powMod value 1 p % p :=
      power_add value (remainder - 1) 1 p
    _ = powMod value (remainder - 1) p * (value % p) % p := by
      rw [powMod_eq value 1 p, pow_one]
    _ = powMod value (remainder - 1) p *
        powMod value (1 + quotient * (p - 1)) p % p := by
      rw [Cryptopals.RSA.prime_period p value quotient hPrime]
    _ = powMod value exponent p := by
      rw [hShape]
      exact (power_add value (remainder - 1) (1 + quotient * (p - 1)) p).symm

def privateCRT (p q exponent ciphertext : Nat) : Nat :=
  (recombine p q (inverseNat q p)
    (powMod ciphertext (exponent % (p - 1)) p)
    (powMod ciphertext (exponent % (q - 1)) q)).toNat

/-- All-residue equality of the actual CRT private transform and the simple
    modular power, including ciphertexts divisible by p or q. -/
theorem privateCRT_eq_powMod (p q exponent ciphertext : Nat)
    (hP : p.Prime) (hQ : q.Prime) (hDistinct : p ≠ q)
    (hPResidue : 0 < exponent % (p - 1))
    (hQResidue : 0 < exponent % (q - 1)) :
    privateCRT p q exponent ciphertext = powMod ciphertext exponent (p * q) := by
  have hPositiveP := hP.pos
  have hPositiveQ := hQ.pos
  have hProduct : 0 < p * q := Nat.mul_pos hPositiveP hPositiveQ
  have hCoprime : p.Coprime q :=
    (hP.coprime_iff_not_dvd).2 (fun divides =>
      hDistinct ((Nat.prime_dvd_prime_iff_eq hP hQ).1 divides))
  have hInverseNat : q * inverseNat q p % p = 1 :=
    inverse_nat_correct q p hP.one_lt hCoprime.symm
  have hInverse : ((q : Int) * (inverseNat q p : Int)) % (p : Int) = 1 := by
    exact_mod_cast hInverseNat
  have hLeft : powMod ciphertext (exponent % (p - 1)) p % p =
      powMod ciphertext exponent (p * q) % p := by
    rw [Nat.mod_eq_of_lt (powMod_bound _ _ _ hPositiveP),
      prime_exponent_reduced p ciphertext exponent hP hPResidue]
    simp only [powMod_eq]
    rw [Nat.mod_mod_of_dvd _ (Nat.dvd_mul_right p q)]
  have hRight : powMod ciphertext (exponent % (q - 1)) q % q =
      powMod ciphertext exponent (p * q) % q := by
    rw [Nat.mod_eq_of_lt (powMod_bound _ _ _ hPositiveQ),
      prime_exponent_reduced q ciphertext exponent hQ hQResidue]
    simp only [powMod_eq]
    rw [Nat.mod_mod_of_dvd _ (Nat.dvd_mul_left q p)]
  unfold privateCRT
  exact recombine_unique p q (inverseNat q p)
    (powMod ciphertext (exponent % (p - 1)) p)
    (powMod ciphertext (exponent % (q - 1)) q)
    (powMod ciphertext exponent (p * q)) hPositiveP hPositiveQ hCoprime
    (powMod_bound _ _ _ hPositiveQ) (powMod_bound _ _ _ hProduct)
    hInverse hLeft hRight

end Cryptopals.RSACrtManual
