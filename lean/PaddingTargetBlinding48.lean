import PaddingAllResidues48

set_option autoImplicit false

namespace Cryptopals.PaddingTargetBlinding48
open Cryptopals.RSA
open Cryptopals.PaddingBlindedHybrid48
open Cryptopals.PaddingAllResidues48
open Cryptopals.PaddingUniformBudget
open Cryptopals.PaddingIntervals

/-- Move a unit message to a chosen canonical target residue using the
    checked extended-Euclidean inverse. -/
def targetFactor (message target modulus : Nat) : Int :=
  ((target : Int) * inverse message modulus) % (modulus : Int)

def targetInverseFactor (message target modulus : Nat) : Int :=
  ((message : Int) * inverse target modulus) % (modulus : Int)

theorem target_factor_bounds (message target modulus : Nat)
    (positiveModulus : 0 < modulus) :
    0 ≤ targetFactor message target modulus ∧
      targetFactor message target modulus < (modulus : Int) := by
  unfold targetFactor
  exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ (by omega)⟩

theorem target_factor_hits (message target modulus : Nat)
    (largeModulus : 1 < modulus)
    (unitMessage : Nat.Coprime message modulus)
    (targetInside : target < modulus) :
    blindedValue (message : Int) (targetFactor message target modulus)
      (modulus : Int) = (target : Int) := by
  have inverseLaw := inverse_correct message modulus largeModulus unitMessage
  have targetNonnegative : 0 ≤ (target : Int) := by omega
  have targetBelow : (target : Int) < (modulus : Int) := by omega
  have targetReduced : (target : Int) % (modulus : Int) = target :=
    Int.emod_eq_of_lt targetNonnegative targetBelow
  unfold blindedValue targetFactor
  calc
    ((message : Int) * (((target : Int) * inverse message modulus) % (modulus : Int))) %
        (modulus : Int) =
      ((message : Int) * ((target : Int) * inverse message modulus)) %
        (modulus : Int) := by
          simp only [Int.mul_emod, Int.emod_emod]
    _ = (((message : Int) * inverse message modulus) * (target : Int)) %
        (modulus : Int) := by
          congr 1
          ring
    _ = (target : Int) := by
      rw [Int.mul_emod, inverseLaw, targetReduced]
      simp [targetReduced]

theorem target_factor_conforms (message target modulus : Nat) (b : Int)
    (largeModulus : 1 < modulus)
    (unitMessage : Nat.Coprime message modulus)
    (targetInside : target < modulus)
    (inPrefix : 2 * b ≤ (target : Int) ∧ (target : Int) < 3 * b) :
    2 * b ≤ blindedValue (message : Int) (targetFactor message target modulus)
        (modulus : Int) ∧
      blindedValue (message : Int) (targetFactor message target modulus)
        (modulus : Int) < 3 * b := by
  simpa only [target_factor_hits message target modulus largeModulus unitMessage
    targetInside] using inPrefix

theorem target_factor_inverse_law (message target modulus : Nat)
    (largeModulus : 1 < modulus)
    (unitMessage : Nat.Coprime message modulus)
    (unitTarget : Nat.Coprime target modulus) :
    (targetFactor message target modulus *
        targetInverseFactor message target modulus) % (modulus : Int) = 1 := by
  have messageInverse := inverse_correct message modulus largeModulus unitMessage
  have targetInverse := inverse_correct target modulus largeModulus unitTarget
  have oneReduced : (1 : Int) % (modulus : Int) = 1 :=
    Int.emod_eq_of_lt (by omega) (by omega)
  unfold targetFactor targetInverseFactor
  calc
    ((((target : Int) * inverse message modulus) % (modulus : Int)) *
        (((message : Int) * inverse target modulus) % (modulus : Int))) %
        (modulus : Int) =
      (((target : Int) * inverse message modulus) *
        ((message : Int) * inverse target modulus)) % (modulus : Int) := by
          simp only [Int.mul_emod, Int.emod_emod]
    _ = (((target : Int) * inverse target modulus) *
        ((message : Int) * inverse message modulus)) % (modulus : Int) := by
          congr 1
          ring
    _ = 1 := by
      rw [Int.mul_emod, targetInverse, messageInverse, one_mul, oneReduced]

theorem power256_lower_endpoint_unit (p q k : Nat)
    (primeP : p.Prime) (primeQ : q.Prime)
    (pOdd : p ≠ 2) (qOdd : q ≠ 2) :
    Nat.Coprime (2 * 256 ^ k) (p * q) := by
  have oddModulus : Odd (p * q) :=
    (primeP.odd_of_ne_two pOdd).mul (primeQ.odd_of_ne_two qOdd)
  have twoUnit : Nat.Coprime 2 (p * q) := Nat.coprime_two_left.mpr oddModulus
  have endpointPower : 2 * 256 ^ k = 2 ^ (8 * k + 1) := by
    calc
      2 * 256 ^ k = 2 * (2 ^ 8) ^ k := by norm_num
      _ = 2 * 2 ^ (8 * k) := by rw [pow_mul]
      _ = 2 ^ (8 * k + 1) := by rw [pow_add, pow_one]; ring
  rw [endpointPower]
  exact (Nat.coprime_pow_left_iff (by omega : 0 < 8 * k + 1)
    2 (p * q)).mpr twoUnit

/-- A named unit target in the prefix supplies both the conforming value and
    the blinding inverse required by the all-residue finite-source theorem. -/
theorem target_blinded_failure_count_128
    (message exponent p q space fuel target : Nat)
    (b : Int) (oracle : Int → Bool)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (positiveExponent : 0 < exponent) (inside : message < p * q)
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (unitTarget : Nat.Coprime target (p * q))
    (targetInside : target < p * q)
    (inPrefix : 2 * b ≤ (target : Int) ∧ (target : Int) < 3 * b)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ ((p * q : Nat) : Int))
    (byteWidth : ((p * q : Nat) : Int) < 65536 * b)
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q))
    (honest : Nat.Coprime message (p * q) → ∀ multiplier,
      oracle multiplier = true ↔
        PrefixAccepted
          (blindedValue (message : Int) (targetFactor message target (p * q))
            ((p * q : Nat) : Int) * multiplier)
          ((p * q : Nat) : Int) b) :
    (allResidueFailure message exponent p q space fuel
        (targetInverseFactor message target (p * q)) b oracle).card * 2 ^ 128 ≤
      space ^ (recoveryTrials (p * q) * samplerAttempts (recoveryTrials (p * q))) := by
  have pLarge : 1 < p := primeP.one_lt
  have qLarge : 1 < q := primeQ.one_lt
  have modulusLarge : 1 < p * q := by nlinarith
  exact all_residue_failure_count_128 message exponent p q space fuel
    (targetFactor message target (p * q))
    (targetInverseFactor message target (p * q)) b oracle
    primeP primeQ distinct positiveExponent inside largePeriod coprimeExponent
    largeB even wide byteWidth within half
    (fun unit => target_factor_inverse_law message target (p * q)
      modulusLarge unit unitTarget)
    (fun unit => target_factor_conforms message target (p * q) b
      modulusLarge unit targetInside inPrefix)
    honest

/-- Mathematical existence witness for odd prime factors and a byte-width
    power: the lower prefix endpoint is a unit target. The factor formula
    depends on the internal message, so this is not a ciphertext-only factor
    selection algorithm. A practical search bound remains separate. -/
theorem power256_endpoint_failure_count_128
    (message exponent p q space fuel k : Nat) (oracle : Int → Bool)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (pOdd : p ≠ 2) (qOdd : q ≠ 2)
    (positiveExponent : 0 < exponent) (inside : message < p * q)
    (largePeriod : 1 < (p - 1) * (q - 1))
    (coprimeExponent : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (largeB : 2 ≤ ((256 ^ k : Nat) : Int))
    (wide : 6 * ((256 ^ k : Nat) : Int) ≤ ((p * q : Nat) : Int))
    (byteWidth : ((p * q : Nat) : Int) < 65536 * ((256 ^ k : Nat) : Int))
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q))
    (honest : Nat.Coprime message (p * q) → ∀ multiplier,
      oracle multiplier = true ↔
        PrefixAccepted
          (blindedValue (message : Int)
            (targetFactor message (2 * 256 ^ k) (p * q))
            ((p * q : Nat) : Int) * multiplier)
          ((p * q : Nat) : Int) ((256 ^ k : Nat) : Int)) :
    (allResidueFailure message exponent p q space fuel
        (targetInverseFactor message (2 * 256 ^ k) (p * q))
        ((256 ^ k : Nat) : Int) oracle).card * 2 ^ 128 ≤
      space ^ (recoveryTrials (p * q) * samplerAttempts (recoveryTrials (p * q))) := by
  have positiveB : 0 < (256 ^ k : Nat) := pow_pos (by omega) _
  have targetInside : 2 * 256 ^ k < p * q := by
    have wideNat : 6 * 256 ^ k ≤ p * q := by exact_mod_cast wide
    omega
  have castEndpoint : ((2 * 256 ^ k : Nat) : Int) =
      2 * ((256 ^ k : Nat) : Int) := by norm_cast
  have inPrefix : 2 * ((256 ^ k : Nat) : Int) ≤ ((2 * 256 ^ k : Nat) : Int) ∧
      ((2 * 256 ^ k : Nat) : Int) < 3 * ((256 ^ k : Nat) : Int) := by
    rw [castEndpoint]
    constructor
    · exact le_refl _
    · have positiveBInt : 0 < ((256 ^ k : Nat) : Int) := by exact_mod_cast positiveB
      omega
  have evenNat : 256 ^ k % 2 = 0 := by
    cases k with
    | zero => norm_num at largeB
    | succ j => rw [pow_succ, Nat.mul_mod]; norm_num
  have evenB : ((256 ^ k : Nat) : Int) % 2 = 0 := by exact_mod_cast evenNat
  exact target_blinded_failure_count_128 message exponent p q space fuel
    (2 * 256 ^ k) ((256 ^ k : Nat) : Int) oracle
    primeP primeQ distinct positiveExponent inside largePeriod coprimeExponent
    (power256_lower_endpoint_unit p q k primeP primeQ pOdd qOdd)
    targetInside inPrefix largeB evenB wide byteWidth within half honest

end Cryptopals.PaddingTargetBlinding48
