import RSAParityPrime
import RSAEntry

set_option autoImplicit false

namespace Cryptopals.ParityReadoutEntry
open FixedXor ModularArithmetic RSAParityExact

structure ClientState where
  bounds : RSAParityExact.State
  ciphertext : Nat
  queries : Nat

def initialClient (modulus ciphertext : Nat) : ClientState :=
  ⟨initial modulus, ciphertext, 0⟩

def updateBounds (state : RSAParityExact.State) (even : Bool) : RSAParityExact.State :=
  if even then ⟨2 * state.lower, state.lower + state.upper, 2 * state.denominator⟩
  else ⟨state.lower + state.upper, 2 * state.upper, 2 * state.denominator⟩

def queryStep (modulus factor : Nat) (oracle : Nat → Bool) (state : ClientState) : ClientState :=
  let nextCiphertext := state.ciphertext * factor % modulus
  ⟨updateBounds state.bounds (oracle nextCiphertext), nextCiphertext, state.queries + 1⟩

/-- Only public inputs and oracle responses enter this executable loop. -/
def queryRun (modulus factor ciphertext : Nat) (oracle : Nat → Bool) : Nat → ClientState
  | 0 => initialClient modulus ciphertext
  | count + 1 => queryStep modulus factor oracle (queryRun modulus factor ciphertext oracle count)

theorem exact_query_count (modulus factor ciphertext count : Nat) (oracle : Nat → Bool) :
    (queryRun modulus factor ciphertext oracle count).queries = count := by
  induction count with
  | zero => rfl
  | succ count ih => simpa only [queryRun, queryStep] using congrArg Nat.succ ih

def OracleCorrect (modulus privateExponent : Nat) (oracle : Nat → Bool) : Prop :=
  ∀ ciphertext < modulus, oracle ciphertext = decide (powMod ciphertext privateExponent modulus % 2 = 0)

theorem client_matches_exact (p q exponent message count : Nat) (oracle : Nat → Bool)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (correct : OracleCorrect (p * q) (RSAEntry.privateExponent p q exponent) oracle) :
    queryRun (p * q) (powMod 2 exponent (p * q)) (powMod message exponent (p * q)) oracle count =
      ⟨RSAParityExact.run count message (p * q), ciphertextAt message exponent (p * q) count, count⟩ := by
  induction count with
  | zero => simp only [queryRun, initialClient, RSAParityExact.run, ciphertextAt, pow_zero, Nat.one_mul]
  | succ count ih =>
    rw [queryRun, ih]
    have positive : 0 < p * q := Nat.mul_pos hp.pos hq.pos
    have nextCipher := ciphertext_next message exponent (p * q) count
    have observation := correct (ciphertextAt message exponent (p * q) (count + 1))
      (powMod_bound _ _ _ positive)
    have inputEqual : 2^(count + 1) * message = 2 * ((RSAParityExact.run count message (p * q)).denominator * message) := by
      rw [run_denominator, pow_succ]
      ring
    have observationExact : oracle (ciphertextAt message exponent (p * q) (count + 1)) =
        decide ((2 * ((RSAParityExact.run count message (p * q)).denominator * message) % (p * q)) % 2 = 0) := by
      simpa only [RSAEntry.privateExponent,
        rsa_parity_oracle_at p q exponent message (count + 1) hp hq distinct coprime, inputEqual] using observation
    dsimp only [queryStep]
    rw [← nextCipher, observationExact]
    simp only [updateBounds, RSAParityExact.run, step, decide_eq_true_eq]

theorem ceiling_candidate_bounds (lower upper denominator message : Nat)
    (positive : 0 < denominator)
    (inside : lower ≤ denominator * message ∧ denominator * message ≤ upper) :
    lower ≤ denominator * ((lower + denominator - 1) / denominator) ∧
      denominator * ((lower + denominator - 1) / denominator) ≤ upper := by
  have decomposition := Nat.mod_add_div (lower + denominator - 1) denominator
  have remainder := Nat.mod_lt (lower + denominator - 1) positive
  have lowerCeiling : lower ≤ denominator * ((lower + denominator - 1) / denominator) := by omega
  have numeratorSmall : lower + denominator - 1 < (message + 1) * denominator := by
    rw [Nat.add_mul, Nat.one_mul, Nat.mul_comm message denominator]
    omega
  have candidateSmall : (lower + denominator - 1) / denominator ≤ message := by
    have strict := (Nat.div_lt_iff_lt_mul positive).mpr numeratorSmall
    omega
  exact ⟨lowerCeiling, (Nat.mul_le_mul_left denominator candidateSmall).trans inside.2⟩

def ceilingReadout (state : ClientState) : Nat :=
  (state.bounds.lower + state.bounds.denominator - 1) / state.bounds.denominator

theorem model_ceiling_exact (count message modulus : Nat)
    (positive : 0 < modulus) (odd : modulus % 2 = 1) (inside : message < modulus)
    (enough : modulus < 2^count) :
    ((RSAParityExact.run count message modulus).lower + (RSAParityExact.run count message modulus).denominator - 1) /
      (RSAParityExact.run count message modulus).denominator = message := by
  have bounds := run_bounds count message modulus positive odd inside
  have actual := exact_bounds_contains _ _ _ _ _ positive bounds
  have denominator := run_denominator count message modulus
  have denominatorPositive : 0 < (RSAParityExact.run count message modulus).denominator := by
    rw [denominator]
    exact Nat.pow_pos (by decide)
  exact run_recovers count message modulus _ positive odd inside enough
    (ceiling_candidate_bounds _ _ _ _ denominatorPositive actual)

def finish (modulus exponent originalCiphertext : Nat) (state : ClientState) : Option Nat :=
  if 0 < state.bounds.denominator ∧ powMod (ceilingReadout state) exponent modulus = originalCiphertext
    then some (ceilingReadout state) else none

def recover (modulus exponent ciphertext count : Nat) (oracle : Nat → Bool) : Option Nat :=
  finish modulus exponent ciphertext (queryRun modulus (powMod 2 exponent modulus) ciphertext oracle count)

theorem complete_readout (p q exponent message count : Nat) (oracle : Nat → Bool)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (odd : (p * q) % 2 = 1) (inside : message < p * q) (enough : p * q < 2^count)
    (correct : OracleCorrect (p * q) (RSAEntry.privateExponent p q exponent) oracle) :
    recover (p * q) exponent (powMod message exponent (p * q)) count oracle = some message := by
  rw [recover, client_matches_exact p q exponent message count oracle hp hq distinct coprime correct]
  have result := model_ceiling_exact count message (p * q) (Nat.mul_pos hp.pos hq.pos) odd inside enough
  have denominatorPositive : 0 < (RSAParityExact.run count message (p * q)).denominator := by
    rw [run_denominator]
    exact Nat.pow_pos (by decide)
  simp only [finish, ceilingReadout, result, denominatorPositive, and_self, ite_true]

def bitLengthBudget (modulus : Nat) : Nat := modulus.size + 1

theorem default_budget_suffices (modulus : Nat) : modulus < 2^(bitLengthBudget modulus) := by
  exact (Nat.lt_size_self modulus).trans_le (Nat.pow_le_pow_right (by decide) (by simp [bitLengthBudget]))

def recoverBytes (width modulus exponent ciphertext count : Nat) (oracle : Nat → Bool) : Option (List Byte) :=
  (recover modulus exponent ciphertext count oracle).map (RSAEntry.fixedBytes width)

theorem complete_bytes (p q exponent count : Nat) (data : List Byte) (oracle : Nat → Bool)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (odd : (p * q) % 2 = 1) (inside : SRP.decodeInteger data < p * q) (enough : p * q < 2^count)
    (correct : OracleCorrect (p * q) (RSAEntry.privateExponent p q exponent) oracle) :
    recoverBytes data.length (p * q) exponent (powMod (SRP.decodeInteger data) exponent (p * q)) count oracle = some data := by
  rw [recoverBytes, complete_readout p q exponent _ count oracle hp hq distinct coprime odd inside enough correct,
    Option.map_some, RSAEntry.fixed_bytes_decode]

def Bad46 (p q exponent : Nat) (data : List Byte) (oracle : Nat → Bool) : Prop :=
  recoverBytes data.length (p * q) exponent (powMod (SRP.decodeInteger data) exponent (p * q))
    (bitLengthBudget (p * q)) oracle ≠ some data ∨
  (queryRun (p * q) (powMod 2 exponent (p * q)) (powMod (SRP.decodeInteger data) exponent (p * q)) oracle
    (bitLengthBudget (p * q))).queries ≠ bitLengthBudget (p * q)

theorem no_bad_46 (p q exponent : Nat) (data : List Byte) (oracle : Nat → Bool)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (odd : (p * q) % 2 = 1) (inside : SRP.decodeInteger data < p * q)
    (correct : OracleCorrect (p * q) (RSAEntry.privateExponent p q exponent) oracle) :
    ¬Bad46 p q exponent data oracle := by
  rintro (wrongOrNone | queries)
  · exact wrongOrNone (complete_bytes p q exponent _ data oracle hp hq distinct coprime odd inside
      (default_budget_suffices (p * q)) correct)
  · exact queries (exact_query_count _ _ _ _ oracle)

end Cryptopals.ParityReadoutEntry
