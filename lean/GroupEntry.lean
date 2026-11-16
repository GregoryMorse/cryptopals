import Solution5_35

set_option autoImplicit false

/-! Complete modular arithmetic entry and public-observation readout.
Operation counts charge modular multiplications, not bit operations.
Neither readout nor candidate construction takes a private exponent. -/
namespace Cryptopals.GroupEntry
open ModularArithmetic

def rounds (exponent : Nat) : Nat :=
  if zero : exponent = 0 then 0 else 1 + rounds (exponent / 2)
termination_by exponent
decreasing_by omega

def countedPower (base exponent modulus : Nat) : Nat × Nat :=
  if zero : exponent = 0 then (1 % modulus, 0) else
    let half := countedPower base (exponent / 2) modulus
    let square := half.1 * half.1 % modulus
    if exponent % 2 = 0 then (square, half.2 + 1)
    else (square * (base % modulus) % modulus, half.2 + 2)
termination_by exponent
decreasing_by omega

theorem counted_value (base exponent modulus : Nat) :
    (countedPower base exponent modulus).1 = powMod base exponent modulus := by
  induction exponent using Nat.strongRecOn with
  | ind exponent ih =>
    by_cases zero : exponent = 0
    · subst exponent; simp [countedPower, powMod]
    · have half := ih (exponent / 2) (by omega)
      rw [countedPower, powMod]
      simp only [zero, ↓reduceDIte]
      split <;> simp only [half]

theorem counted_work_le_rounds (base exponent modulus : Nat) :
    (countedPower base exponent modulus).2 ≤ 2 * rounds exponent := by
  induction exponent using Nat.strongRecOn with
  | ind exponent ih =>
    by_cases zero : exponent = 0
    · subst exponent; simp [countedPower, rounds]
    · have half := ih (exponent / 2) (by omega)
      rw [countedPower, rounds]
      simp only [zero, ↓reduceDIte]
      split <;> omega

theorem positive_rounds (exponent : Nat) (positive : 0 < exponent) :
    rounds exponent = exponent.log2 + 1 := by
  induction exponent using Nat.strongRecOn with
  | ind exponent ih =>
    by_cases large : 2 ≤ exponent
    · have halfPositive : 0 < exponent / 2 := by omega
      rw [rounds, dite_eq_right (by omega), ih (exponent / 2) (by omega) halfPositive,
        Nat.log2_def exponent, ite_eq_left large]
      omega
    · have one : exponent = 1 := by omega
      subst exponent
      simp [rounds, Nat.log2_def]

theorem rounds_logarithmic (exponent : Nat) : rounds exponent ≤ exponent.log2 + 1 := by
  by_cases zero : exponent = 0
  · subst exponent; simp [rounds]
  · exact Nat.le_of_eq (positive_rounds exponent (by omega))

theorem multiplication_cap (base exponent modulus : Nat) :
    (countedPower base exponent modulus).2 ≤ 2 * (exponent.log2 + 1) :=
  Nat.le_trans (counted_work_le_rounds base exponent modulus)
    (Nat.mul_le_mul_left 2 (rounds_logarithmic exponent))

structure Exchange where
  alicePublic : Nat
  bobPublic : Nat
  aliceShared : Nat
  bobShared : Nat

def exchange (modulus generator alice bob : Nat) : Exchange :=
  let publicA := DiffieHellman.publicValue modulus generator alice
  let publicB := DiffieHellman.publicValue modulus generator bob
  { alicePublic := publicA, bobPublic := publicB
    aliceShared := DiffieHellman.shared modulus publicB alice
    bobShared := DiffieHellman.shared modulus publicA bob }

theorem exchange_agrees (modulus generator alice bob : Nat) :
    (exchange modulus generator alice bob).aliceShared =
      (exchange modulus generator alice bob).bobShared :=
  DiffieHellman.agreement modulus generator alice bob

theorem derived_outputs_agree {Key : Type} (derive : Nat → Key) (modulus generator alice bob : Nat) :
    derive (exchange modulus generator alice bob).aliceShared =
      derive (exchange modulus generator alice bob).bobShared :=
  congrArg derive (exchange_agrees modulus generator alice bob)

def exchangeWork (modulus generator alice bob : Nat) : Nat :=
  (countedPower generator alice modulus).2 + (countedPower generator bob modulus).2 +
    (countedPower (DiffieHellman.publicValue modulus generator bob) alice modulus).2 +
    (countedPower (DiffieHellman.publicValue modulus generator alice) bob modulus).2

theorem exchange_work_cap (modulus generator alice bob : Nat) :
    exchangeWork modulus generator alice bob ≤ 4 * (alice.log2 + bob.log2 + 2) := by
  have a := multiplication_cap generator alice modulus
  have b := multiplication_cap generator bob modulus
  have sa := multiplication_cap (DiffieHellman.publicValue modulus generator bob) alice modulus
  have sb := multiplication_cap (DiffieHellman.publicValue modulus generator alice) bob modulus
  unfold exchangeWork
  omega

def Supported (modulus generator : Nat) : Prop :=
  generator % modulus = 0 ∨ generator % modulus = 1 ∨ generator % modulus = modulus - 1

instance (modulus generator : Nat) : Decidable (Supported modulus generator) :=
  inferInstanceAs (Decidable (_ ∨ _ ∨ _))

def candidates (modulus generator : Nat) : List Nat :=
  if 2 < modulus then
    if generator % modulus = 0 then [0, 1]
    else if generator % modulus = 1 then [1]
    else if generator % modulus = modulus - 1 then [1, modulus - 1] else []
  else []

theorem candidate_count (modulus generator : Nat) : (candidates modulus generator).length ≤ 2 := by
  unfold candidates
  split
  · split
    · simp
    · split
      · simp
      · split <;> simp
  · simp

theorem candidates_zero (modulus generator : Nat) (large : 2 < modulus)
    (residue : generator % modulus = 0) : candidates modulus generator = [0, 1] := by
  rw [candidates, ite_eq_left large, ite_eq_left residue]

theorem candidates_one (modulus generator : Nat) (large : 2 < modulus)
    (residue : generator % modulus = 1) : candidates modulus generator = [1] := by
  rw [candidates, ite_eq_left large, ite_eq_right (by omega), ite_eq_left residue]

theorem candidates_minus_one (modulus generator : Nat) (large : 2 < modulus)
    (residue : generator % modulus = modulus - 1) : candidates modulus generator = [1, modulus - 1] := by
  rw [candidates, ite_eq_left large, ite_eq_right (by omega), ite_eq_right (by omega), ite_eq_left residue]

theorem zero_residue_power (modulus generator exponent : Nat) (large : 1 < modulus)
    (residue : generator % modulus = 0) :
    powMod generator exponent modulus = if exponent = 0 then 1 else 0 := by
  by_cases zero : exponent = 0
  · subst exponent; simp [powMod, Nat.mod_eq_of_lt large]
  · rw [← reduced_base, residue, zero_positive_power exponent modulus (by omega)]
    simp [zero]

theorem one_residue_power (modulus generator exponent : Nat) (large : 1 < modulus)
    (residue : generator % modulus = 1) : powMod generator exponent modulus = 1 := by
  rw [← reduced_base, residue, one_power, Nat.mod_eq_of_lt large]

theorem minus_one_residue_power (modulus generator exponent : Nat) (large : 1 < modulus)
    (residue : generator % modulus = modulus - 1) :
    powMod generator exponent modulus = if exponent % 2 = 0 then 1 else modulus - 1 := by
  rw [← reduced_base, residue]
  by_cases even : exponent % 2 = 0
  · rw [ite_eq_left even]
    have form : exponent = 2 * (exponent / 2) := by omega
    rw [form]
    exact GeneratorMITM.minus_one_even modulus (exponent / 2) large
  · rw [ite_eq_right even]
    have rem := Nat.mod_lt exponent (by decide : 0 < 2)
    have form : exponent = 2 * (exponent / 2) + 1 := by omega
    rw [form]
    exact GeneratorMITM.minus_one_odd modulus (exponent / 2) large

theorem power_in_candidates (modulus generator exponent : Nat) (large : 2 < modulus)
    (supported : Supported modulus generator) : powMod generator exponent modulus ∈ candidates modulus generator := by
  rcases supported with zero | one | negative
  · rw [zero_residue_power modulus generator exponent (by omega) zero]
    rw [candidates_zero modulus generator large zero]
    split <;> simp
  · rw [one_residue_power modulus generator exponent (by omega) one]
    rw [candidates_one modulus generator large one]
    simp
  · rw [minus_one_residue_power modulus generator exponent (by omega) negative,
      candidates_minus_one modulus generator large negative]
    split <;> simp

theorem candidate_has_exponent (modulus generator value : Nat) (large : 2 < modulus)
    (supported : Supported modulus generator) (member : value ∈ candidates modulus generator) :
    ∃ exponent, powMod generator exponent modulus = value := by
  rcases supported with zero | one | negative
  · rw [candidates_zero modulus generator large zero] at member
    have member : value = 0 ∨ value = 1 := by simpa using member
    rcases member with same | same
    · subst value; exact ⟨1, by simpa using zero_residue_power modulus generator 1 (by omega) zero⟩
    · subst value; exact ⟨0, by simp [powMod, Nat.mod_eq_of_lt (by omega : 1 < modulus)]⟩
  · rw [candidates_one modulus generator large one] at member
    have member : value = 1 := List.mem_singleton.mp member
    subst value
    exact ⟨0, by simp [powMod, Nat.mod_eq_of_lt (by omega : 1 < modulus)]⟩
  · rw [candidates_minus_one modulus generator large negative] at member
    have member : value = 1 ∨ value = modulus - 1 := by simpa using member
    rcases member with same | same
    · subst value; exact ⟨0, by simp [powMod, Nat.mod_eq_of_lt (by omega : 1 < modulus)]⟩
    · subst value; exact ⟨1, by simpa using minus_one_residue_power modulus generator 1 (by omega) negative⟩

theorem candidates_exact (modulus generator value : Nat) (large : 2 < modulus)
    (supported : Supported modulus generator) :
    value ∈ candidates modulus generator ↔
      ∃ alice bob, DiffieHellman.shared modulus (DiffieHellman.publicValue modulus generator bob) alice = value := by
  constructor
  · intro member
    obtain ⟨exponent, power⟩ := candidate_has_exponent modulus generator value large supported member
    exact ⟨1, exponent, by rw [DiffieHellman.shared_exponent]; simpa using power⟩
  · rintro ⟨alice, bob, shared⟩
    rw [DiffieHellman.shared_exponent] at shared
    rw [← shared]
    exact power_in_candidates modulus generator (alice * bob) large supported

def readValue (modulus generator publicA publicB : Nat) : Nat :=
  if generator % modulus = 0 then if publicA = 1 ∨ publicB = 1 then 1 else 0
  else if generator % modulus = 1 then 1
  else if publicA = modulus - 1 ∧ publicB = modulus - 1 then modulus - 1 else 1

def recoverPublic (modulus generator publicA publicB : Nat) : Option Nat :=
  if 2 < modulus ∧ Supported modulus generator ∧
      publicA ∈ candidates modulus generator ∧ publicB ∈ candidates modulus generator then
    some (readValue modulus generator publicA publicB)
  else none

theorem product_even_iff (alice bob : Nat) :
    (alice * bob) % 2 = 0 ↔ alice % 2 = 0 ∨ bob % 2 = 0 := by
  have a := Nat.mod_lt alice (by decide : 0 < 2)
  have b := Nat.mod_lt bob (by decide : 0 < 2)
  rw [Nat.mul_mod]
  by_cases ae : alice % 2 = 0
  · simp [ae]
  · have ao : alice % 2 = 1 := by omega
    by_cases be : bob % 2 = 0
    · simp [ao, be]
    · have bo : bob % 2 = 1 := by omega
      simp [ao, bo]

theorem read_value_from_observations (modulus generator alice bob : Nat)
    (large : 2 < modulus) (supported : Supported modulus generator) :
    readValue modulus generator (DiffieHellman.publicValue modulus generator alice)
      (DiffieHellman.publicValue modulus generator bob) =
      DiffieHellman.shared modulus (DiffieHellman.publicValue modulus generator bob) alice := by
  rw [DiffieHellman.shared_exponent]
  unfold DiffieHellman.publicValue
  rcases supported with zero | one | negative
  · rw [zero_residue_power modulus generator alice (by omega) zero,
      zero_residue_power modulus generator bob (by omega) zero,
      zero_residue_power modulus generator (alice * bob) (by omega) zero]
    by_cases az : alice = 0 <;> by_cases bz : bob = 0 <;> simp [readValue, zero, az, bz, Nat.mul_eq_zero]
  · simp only [one_residue_power modulus generator _ (by omega) one, readValue, one]
    simp
  · have nonzero : generator % modulus ≠ 0 := by omega
    have notOne : generator % modulus ≠ 1 := by omega
    have distinct : modulus - 1 ≠ 1 := by omega
    rw [minus_one_residue_power modulus generator alice (by omega) negative,
      minus_one_residue_power modulus generator bob (by omega) negative,
      minus_one_residue_power modulus generator (alice * bob) (by omega) negative]
    by_cases ae : alice % 2 = 0 <;> by_cases be : bob % 2 = 0 <;>
      simp [readValue, nonzero, notOne, ae, be, product_even_iff, Ne.symm distinct]

theorem public_readout_complete (modulus generator alice bob : Nat) (large : 2 < modulus)
    (supported : Supported modulus generator) :
    recoverPublic modulus generator (DiffieHellman.publicValue modulus generator alice)
      (DiffieHellman.publicValue modulus generator bob) =
      some (DiffieHellman.shared modulus (DiffieHellman.publicValue modulus generator bob) alice) := by
  have a := power_in_candidates modulus generator alice large supported
  have b := power_in_candidates modulus generator bob large supported
  simp only [DiffieHellman.publicValue] at a b ⊢
  rw [recoverPublic, ite_eq_left ⟨large, supported, a, b⟩]
  exact congrArg some (read_value_from_observations modulus generator alice bob large supported)

theorem public_readout_sound (modulus generator publicA publicB answer : Nat)
    (found : recoverPublic modulus generator publicA publicB = some answer) :
    2 < modulus ∧ Supported modulus generator ∧
      ∃ alice bob, DiffieHellman.publicValue modulus generator alice = publicA ∧
        DiffieHellman.publicValue modulus generator bob = publicB ∧
        DiffieHellman.shared modulus publicB alice = answer := by
  have original := found
  unfold recoverPublic at found
  split at found
  · rename_i admitted
    obtain ⟨alice, a⟩ := candidate_has_exponent modulus generator publicA admitted.1 admitted.2.1 admitted.2.2.1
    obtain ⟨bob, b⟩ := candidate_has_exponent modulus generator publicB admitted.1 admitted.2.1 admitted.2.2.2
    have complete := public_readout_complete modulus generator alice bob admitted.1 admitted.2.1
    change DiffieHellman.publicValue modulus generator alice = publicA at a
    change DiffieHellman.publicValue modulus generator bob = publicB at b
    rw [a, b, original] at complete
    exact ⟨admitted.1, admitted.2.1, alice, bob, a, b, (Option.some.inj complete).symm⟩
  · contradiction

theorem unsupported_rejected (modulus generator publicA publicB : Nat)
    (unsupported : ¬Supported modulus generator) : recoverPublic modulus generator publicA publicB = none := by
  simp [recoverPublic, unsupported]

theorem malformed_public_rejected (modulus generator publicA publicB : Nat)
    (malformed : publicA ∉ candidates modulus generator ∨ publicB ∉ candidates modulus generator) :
    recoverPublic modulus generator publicA publicB = none := by
  rcases malformed with bad | bad <;> simp [recoverPublic, bad]

theorem recovered_value_bounded (modulus generator publicA publicB answer : Nat)
    (found : recoverPublic modulus generator publicA publicB = some answer) : answer < modulus := by
  obtain ⟨large, _, alice, _, _, _, shared⟩ := public_readout_sound _ _ _ _ _ found
  rw [← shared]
  exact powMod_bound _ _ _ (by omega)

theorem public_derived_value {Key : Type} (derive : Nat → Key) (modulus generator alice bob : Nat)
    (large : 2 < modulus) (supported : Supported modulus generator) :
    (recoverPublic modulus generator (DiffieHellman.publicValue modulus generator alice)
      (DiffieHellman.publicValue modulus generator bob)).map derive =
      some (derive (DiffieHellman.shared modulus (DiffieHellman.publicValue modulus generator bob) alice)) := by
  rw [public_readout_complete modulus generator alice bob large supported]
  rfl

end Cryptopals.GroupEntry
