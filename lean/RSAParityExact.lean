import Solution6_46
import ModularArithmetic

namespace Cryptopals.RSAParityExact

/-- Every query's bit is the next binary digit of m/n for odd n. -/
theorem parity_of_quotient (x n : Nat) (_positive : 0 < n) (odd : n % 2 = 1) :
    ((2 * x % n) % 2 = 0) ↔ (((2 * x / n) % 2) = 0) := by
  have hmod : (((2 * x % n) % 2) + ((2 * x / n) % 2)) % 2 = 0 := by
    calc
      _ = (2 * x % n + n * (2 * x / n)) % 2 := by
        simp [Nat.add_mod, Nat.mul_mod, odd]
      _ = (2 * x) % 2 := by rw [Nat.mod_add_div]
      _ = 0 := by omega
  have small (a b : Nat) (ha : a < 2) (hb : b < 2)
      (h : (a + b) % 2 = 0) : (a = 0 ↔ b = 0) := by omega
  exact small _ _ (Nat.mod_lt _ (by omega)) (Nat.mod_lt _ (by omega)) hmod

theorem quotient_double (x n : Nat) (positive : 0 < n) :
    (2 * x) / n = 2 * (x / n) + (2 * (x % n)) / n := by
  calc
    (2 * x) / n = (2 * (x % n) + (2 * (x / n)) * n) / n := by
      congr 1
      calc
        2 * x = 2 * (x % n + n * (x / n)) :=
          congrArg (fun value => 2 * value) (Nat.mod_add_div x n).symm
        _ = 2 * (x % n) + (2 * (x / n)) * n := by
          simp [Nat.add_mul, Nat.mul_assoc, Nat.mul_comm]
    _ = 2 * (x / n) + (2 * (x % n)) / n := by
      rw [Nat.add_mul_div_right _ _ positive]
      omega

def ExactBounds (lower upper denominator message modulus : Nat) : Prop :=
  let quotient := denominator * message / modulus
  lower = quotient * modulus ∧ upper = (quotient + 1) * modulus

theorem even_step (lower upper denominator message modulus : Nat)
    (positive : 0 < modulus) (odd : modulus % 2 = 1)
    (bounds : ExactBounds lower upper denominator message modulus)
    (queryEven : ((2 * (denominator * message) % modulus) % 2 = 0)) :
    ExactBounds (2 * lower) (lower + upper) (2 * denominator) message modulus := by
  let q := denominator * message / modulus
  let t := (2 * ((denominator * message) % modulus)) / modulus
  have ht : t < 2 := by
    dsimp [t]
    have rem := Nat.mod_lt (denominator * message) positive
    apply (Nat.div_lt_iff_lt_mul positive).mpr
    omega
  have hq : (2 * (denominator * message)) / modulus = 2 * q + t :=
    quotient_double (denominator * message) modulus positive
  have hparity : ((2 * (denominator * message) / modulus) % 2) = 0 :=
    (parity_of_quotient (denominator * message) modulus positive odd).mp queryEven
  have htzero : t = 0 := by
    have small (a b : Nat) (bound : b < 2) (parity : (2 * a + b) % 2 = 0) :
        b = 0 := by omega
    exact small q t ht (by simpa only [hq] using hparity)
  change lower = q * modulus ∧ upper = (q + 1) * modulus at bounds
  unfold ExactBounds
  dsimp only
  have hden : (2 * denominator) * message = 2 * (denominator * message) := by
    simp [Nat.mul_assoc]
  rw [hden, hq, htzero]
  simp only [Nat.add_zero]
  constructor
  · calc
      2 * lower = 2 * (q * modulus) := by rw [bounds.1]
      _ = (2 * q) * modulus := by simp [Nat.mul_assoc]
  · calc
      lower + upper = q * modulus + (q + 1) * modulus := by rw [bounds.1, bounds.2]
      _ = (q + (q + 1)) * modulus := (Nat.add_mul q (q + 1) modulus).symm
      _ = (2 * q + 1) * modulus := by congr 1; omega

theorem odd_step (lower upper denominator message modulus : Nat)
    (positive : 0 < modulus) (odd : modulus % 2 = 1)
    (bounds : ExactBounds lower upper denominator message modulus)
    (queryOdd : ((2 * (denominator * message) % modulus) % 2 = 1)) :
    ExactBounds (lower + upper) (2 * upper) (2 * denominator) message modulus := by
  let q := denominator * message / modulus
  let t := (2 * ((denominator * message) % modulus)) / modulus
  have ht : t < 2 := by
    dsimp [t]
    have rem := Nat.mod_lt (denominator * message) positive
    apply (Nat.div_lt_iff_lt_mul positive).mpr
    omega
  have hq : (2 * (denominator * message)) / modulus = 2 * q + t :=
    quotient_double (denominator * message) modulus positive
  have quotientNotEven : (2 * (denominator * message) / modulus) % 2 ≠ 0 := by
    intro even
    have remainderEven :=
      (parity_of_quotient (denominator * message) modulus positive odd).mpr even
    omega
  have hparity : (2 * (denominator * message) / modulus) % 2 = 1 := by
    have bound := Nat.mod_lt (2 * (denominator * message) / modulus) (by omega : 0 < 2)
    omega
  have htone : t = 1 := by
    have small (a b : Nat) (bound : b < 2) (parity : (2 * a + b) % 2 = 1) :
        b = 1 := by omega
    exact small q t ht (by simpa only [hq] using hparity)
  change lower = q * modulus ∧ upper = (q + 1) * modulus at bounds
  unfold ExactBounds
  dsimp only
  have hden : (2 * denominator) * message = 2 * (denominator * message) := by
    simp [Nat.mul_assoc]
  rw [hden, hq, htone]
  constructor
  · calc
      lower + upper = q * modulus + (q + 1) * modulus := by rw [bounds.1, bounds.2]
      _ = (q + (q + 1)) * modulus := (Nat.add_mul q (q + 1) modulus).symm
      _ = (2 * q + 1) * modulus := by congr 1; omega
  · calc
      2 * upper = 2 * ((q + 1) * modulus) := by rw [bounds.2]
      _ = (2 * (q + 1)) * modulus := by simp [Nat.mul_assoc]
      _ = (2 * q + 1 + 1) * modulus := by congr 1

/-- The ciphertext after i homomorphic doublings, starting at i=0. -/
def ciphertextAt (message exponent modulus count : Nat) : Nat :=
  Cryptopals.ModularArithmetic.powMod (2^count * message) exponent modulus

theorem ciphertext_next (message exponent modulus count : Nat) :
    ciphertextAt message exponent modulus (count + 1) =
      ciphertextAt message exponent modulus count *
        Cryptopals.ModularArithmetic.powMod 2 exponent modulus % modulus := by
  unfold ciphertextAt
  have product := Cryptopals.ModularArithmetic.product_power
    (2^count * message) 2 exponent modulus
  have algebra : 2^(count + 1) * message = (2^count * message) * 2 := by
    simp [Nat.pow_succ, Nat.mul_comm, Nat.mul_left_comm]
  rw [algebra]
  exact product

theorem decrypted_ciphertext_at (decrypt : Nat → Nat)
    (message exponent modulus count : Nat)
    (roundtrip : ∀ value, decrypt (Cryptopals.ModularArithmetic.powMod value exponent modulus) =
      value % modulus) :
    decrypt (ciphertextAt message exponent modulus count) =
      (2^count * message) % modulus := roundtrip _

structure State where
  lower : Nat
  upper : Nat
  denominator : Nat

def initial (modulus : Nat) : State := ⟨0, modulus, 1⟩
def step (message modulus : Nat) (state : State) : State :=
  if (2 * (state.denominator * message) % modulus) % 2 = 0 then
    ⟨2 * state.lower, state.lower + state.upper, 2 * state.denominator⟩
  else
    ⟨state.lower + state.upper, 2 * state.upper, 2 * state.denominator⟩
def run (steps message modulus : Nat) : State :=
  match steps with
  | 0 => initial modulus
  | count + 1 => step message modulus (run count message modulus)

theorem initial_bounds (message modulus : Nat) (_positive : 0 < modulus)
    (inside : message < modulus) :
    ExactBounds (initial modulus).lower (initial modulus).upper
      (initial modulus).denominator message modulus := by
  unfold initial ExactBounds
  simp [Nat.div_eq_of_lt inside]

theorem step_bounds (message modulus : Nat) (state : State)
    (positive : 0 < modulus) (odd : modulus % 2 = 1)
    (bounds : ExactBounds state.lower state.upper state.denominator message modulus) :
    ExactBounds (step message modulus state).lower (step message modulus state).upper
      (step message modulus state).denominator message modulus := by
  unfold step
  split
  · rename_i even
    exact even_step _ _ _ _ _ positive odd bounds even
  · rename_i notEven
    have oddBit : (2 * (state.denominator * message) % modulus) % 2 = 1 := by
      have bound := Nat.mod_lt (2 * (state.denominator * message) % modulus)
        (by omega : 0 < 2)
      omega
    exact odd_step _ _ _ _ _ positive odd bounds oddBit

theorem run_bounds (steps message modulus : Nat) (positive : 0 < modulus)
    (odd : modulus % 2 = 1) (inside : message < modulus) :
    ExactBounds (run steps message modulus).lower (run steps message modulus).upper
      (run steps message modulus).denominator message modulus := by
  induction steps with
  | zero => exact initial_bounds message modulus positive inside
  | succ count ih => exact step_bounds message modulus _ positive odd ih

theorem run_denominator (steps message modulus : Nat) :
    (run steps message modulus).denominator = 2^steps := by
  induction steps with
  | zero => rfl
  | succ count ih =>
      simp only [run, step]
      split <;> simp [ih, Nat.pow_succ, Nat.mul_comm]

theorem exact_width (lower upper denominator message modulus : Nat)
    (bounds : ExactBounds lower upper denominator message modulus) :
    upper - lower = modulus := by
  unfold ExactBounds at bounds
  rcases bounds with ⟨hlo, hup⟩
  rw [hlo, hup]
  simp [Nat.add_mul]

theorem run_width (steps message modulus : Nat) (positive : 0 < modulus)
    (odd : modulus % 2 = 1) (inside : message < modulus) :
    (run steps message modulus).upper - (run steps message modulus).lower = modulus :=
  exact_width _ _ _ _ _ (run_bounds steps message modulus positive odd inside)

theorem exact_bounds_contains (lower upper denominator message modulus : Nat)
    (positive : 0 < modulus)
    (bounds : ExactBounds lower upper denominator message modulus) :
    lower ≤ denominator * message ∧ denominator * message ≤ upper := by
  let q := denominator * message / modulus
  have decompose := Nat.mod_add_div (denominator * message) modulus
  have rem := Nat.mod_lt (denominator * message) positive
  change lower = q * modulus ∧ upper = (q + 1) * modulus at bounds
  rcases bounds with ⟨hlo, hup⟩
  rw [hlo, hup]
  have upper_eq : (q + 1) * modulus = q * modulus + modulus := by
    simp [Nat.add_mul]
  rw [upper_eq]
  have decompose' : denominator * message = q * modulus +
      denominator * message % modulus := by
    simpa [q, Nat.add_comm, Nat.mul_comm] using decompose.symm
  omega

theorem narrow_interval_unique (lower upper denominator message candidate : Nat)
    (width : upper - lower < denominator)
    (actual : lower ≤ denominator * message ∧ denominator * message ≤ upper)
    (candidateBounds : lower ≤ denominator * candidate ∧
      denominator * candidate ≤ upper) : candidate = message := by
  by_cases less : candidate < message
  · have next : denominator * (candidate + 1) ≤ denominator * message :=
      Nat.mul_le_mul_left denominator (by omega)
    rw [Nat.mul_add] at next
    simp only [Nat.mul_one] at next
    omega
  by_cases greater : message < candidate
  · have next : denominator * (message + 1) ≤ denominator * candidate :=
      Nat.mul_le_mul_left denominator (by omega)
    rw [Nat.mul_add] at next
    simp only [Nat.mul_one] at next
    omega
  omega

theorem run_recovers (steps message modulus candidate : Nat)
    (positive : 0 < modulus) (odd : modulus % 2 = 1)
    (inside : message < modulus) (enough : modulus < 2^steps)
    (candidateBounds : (run steps message modulus).lower ≤
        (run steps message modulus).denominator * candidate ∧
      (run steps message modulus).denominator * candidate ≤
        (run steps message modulus).upper) : candidate = message := by
  have bounds := run_bounds steps message modulus positive odd inside
  have actual := exact_bounds_contains _ _ _ _ _ positive bounds
  have width := run_width steps message modulus positive odd inside
  have denominator := run_denominator steps message modulus
  exact narrow_interval_unique
    (run steps message modulus).lower (run steps message modulus).upper
    (run steps message modulus).denominator message candidate
    (by rw [width, denominator]; exact enough) actual candidateBounds

end Cryptopals.RSAParityExact
