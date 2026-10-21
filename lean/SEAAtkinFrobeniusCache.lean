import SEAAtkinComposition
import Mathlib.FieldTheory.Finite.Basic
import Mathlib.Data.Nat.Bits

set_option autoImplicit false

/-! Evaluation correctness for the Atkin host's cached Frobenius
composition. The cache stores repeated squarings of the polynomial action
on the fiber, then binary composition selects a requested power. -/
namespace Cryptopals.SEAAtkinFrobeniusCache

open Polynomial SEAAtkinComposition

theorem frobenius_preserves_fiber_root {F K : Type*} [Field F] [Fintype F]
    [Field K] [Algebra F K] (fiber : F[X]) (root : K)
    (rootOfFiber : aeval root fiber = 0) :
    aeval (root ^ Nat.card F) fiber = 0 := by
  have mapped := Polynomial.aeval_algHom_apply
    (FiniteField.frobeniusAlgHom F K) root fiber
  simp only [FiniteField.coe_frobeniusAlgHom,
    Nat.card_eq_fintype_card] at mapped ⊢
  rw [mapped, rootOfFiber]
  exact map_zero (FiniteField.frobeniusAlgHom F K)

theorem frobenius_power_preserves_fiber_root {F K : Type*} [Field F] [Fintype F]
    [Field K] [Algebra F K] (fiber : F[X]) (root : K)
    (rootOfFiber : aeval root fiber = 0) (n : Nat) :
    aeval (root ^ (Nat.card F) ^ n) fiber = 0 := by
  induction n with
  | zero => simpa using rootOfFiber
  | succ n ih =>
      rw [pow_succ, pow_mul]
      exact frobenius_preserves_fiber_root fiber _ ih

/-- The host stores `X^q` modulo the fiber, then repeatedly composes the
last cached polynomial with itself. Entry `bit` acts as `q^(2^bit)` on
every actual root. -/
noncomputable def squareTower {F : Type*} [Field F] [Fintype F]
    (fiber : F[X]) : Nat → F[X]
  | 0 => (X ^ Nat.card F) %ₘ fiber
  | n + 1 => composeMod fiber (squareTower fiber n) (squareTower fiber n)

theorem square_tower_at_root {F K : Type*} [Field F] [Fintype F]
    [Field K] [Algebra F K]
    (fiber : F[X]) (bit : Nat) (root : K)
    (rootOfFiber : aeval root fiber = 0) :
    aeval root (squareTower fiber bit) =
      root ^ (Nat.card F) ^ (2 ^ bit) := by
  induction bit generalizing root with
  | zero =>
      simp only [squareTower, pow_zero, pow_one]
      rw [aeval_modByMonic_eq_self_of_root rootOfFiber, aeval_X_pow]
  | succ bit ih =>
      have first := ih root rootOfFiber
      have nextRoot : aeval (root ^ (Nat.card F) ^ (2 ^ bit)) fiber = 0 :=
        frobenius_power_preserves_fiber_root fiber root rootOfFiber (2 ^ bit)
      have second := ih (root ^ (Nat.card F) ^ (2 ^ bit)) nextRoot
      change aeval root
        (composeMod fiber (squareTower fiber bit) (squareTower fiber bit)) = _
      rw [compose_mod_at_root fiber (squareTower fiber bit)
        (squareTower fiber bit) root rootOfFiber, first, second]
      rw [← pow_mul]
      congr 1
      rw [pow_succ, pow_mul, pow_two]

def ActsAs {F K : Type*} [Field F] [Fintype F]
    [Field K] [Algebra F K]
    (fiber polynomial : F[X]) (iterations : Nat) : Prop :=
  ∀ root : K, aeval root fiber = 0 →
    aeval root polynomial = root ^ (Nat.card F) ^ iterations

theorem compose_mod_acts_as {F K : Type*} [Field F] [Fintype F]
    [Field K] [Algebra F K]
    (fiber left right : F[X]) (leftSteps rightSteps : Nat)
    (leftActs : ActsAs (K := K) fiber left leftSteps)
    (rightActs : ActsAs (K := K) fiber right rightSteps) :
    ActsAs (K := K) fiber (composeMod fiber left right)
      (leftSteps + rightSteps) := by
  intro root rootOfFiber
  have rightValue := rightActs root rootOfFiber
  have rightRoot := frobenius_power_preserves_fiber_root
    fiber root rootOfFiber rightSteps
  have leftValue := leftActs (root ^ (Nat.card F) ^ rightSteps) rightRoot
  rw [compose_mod_at_root fiber left right root rootOfFiber,
    rightValue, leftValue]
  calc
    (root ^ (Nat.card F) ^ rightSteps) ^ (Nat.card F) ^ leftSteps =
        root ^ ((Nat.card F) ^ rightSteps * (Nat.card F) ^ leftSteps) := by
          rw [pow_mul]
    _ = root ^ (Nat.card F) ^ (leftSteps + rightSteps) := by
      rw [pow_add, mul_comm]

theorem square_tower_acts_as {F K : Type*} [Field F] [Fintype F]
    [Field K] [Algebra F K]
    (fiber : F[X]) (bit : Nat) :
    ActsAs (K := K) fiber (squareTower fiber bit) (2 ^ bit) := by
  intro root rootOfFiber
  exact square_tower_at_root fiber bit root rootOfFiber

noncomputable def scanBits {F : Type*} [Field F] [Fintype F]
    (fiber : F[X]) (bit : Nat) : List Bool → F[X] → F[X]
  | [], accumulator => accumulator
  | selected :: rest, accumulator =>
      scanBits fiber (bit + 1) rest
        (if selected then
          composeMod fiber accumulator (squareTower fiber bit)
         else accumulator)

def bitsWeight (bit : Nat) : List Bool → Nat
  | [] => 0
  | selected :: rest =>
      (if selected then 2 ^ bit else 0) + bitsWeight (bit + 1) rest

theorem bits_weight_succ (bit : Nat) (bits : List Bool) :
    bitsWeight (bit + 1) bits = 2 * bitsWeight bit bits := by
  induction bits generalizing bit with
  | nil => simp [bitsWeight]
  | cons selected rest ih =>
      cases selected with
      | false =>
          simp only [bitsWeight, Bool.false_eq_true, ↓reduceIte, zero_add]
          rw [ih (bit + 1)]
      | true =>
          simp only [bitsWeight, ↓reduceIte]
          rw [ih (bit + 1), pow_succ, Nat.mul_add]
          omega

theorem bits_weight_of_nat (n : Nat) : bitsWeight 0 n.bits = n := by
  induction n using Nat.binaryRec' with
  | zero => simp [bitsWeight]
  | bit selected n valid ih =>
      rw [Nat.bits_append_bit n selected valid]
      simp only [bitsWeight, pow_zero]
      rw [bits_weight_succ, ih]
      cases selected <;> simp [Nat.bit, Nat.add_comm]

theorem scan_bits_acts_as {F K : Type*} [Field F] [Fintype F]
    [Field K] [Algebra F K]
    (fiber : F[X]) (bit : Nat) (bits : List Bool)
    (accumulator : F[X]) (steps : Nat)
    (accumulatorActs : ActsAs (K := K) fiber accumulator steps) :
    ActsAs (K := K) fiber (scanBits fiber bit bits accumulator)
      (steps + bitsWeight bit bits) := by
  induction bits generalizing bit accumulator steps with
  | nil => simpa [scanBits, bitsWeight] using accumulatorActs
  | cons selected rest ih =>
      cases selected with
      | false =>
          have next := ih (bit + 1) accumulator steps accumulatorActs
          simpa [scanBits, bitsWeight] using next
      | true =>
          have updated := compose_mod_acts_as fiber accumulator
            (squareTower fiber bit) steps (2 ^ bit)
            accumulatorActs (square_tower_acts_as (K := K) fiber bit)
          have next := ih (bit + 1)
            (composeMod fiber accumulator (squareTower fiber bit))
            (steps + 2 ^ bit) updated
          simpa [scanBits, bitsWeight, Nat.add_assoc] using next

theorem cached_frobenius_at_root {F K : Type*} [Field F] [Fintype F]
    [Field K] [Algebra F K]
    (fiber : F[X]) (iterations : Nat) (root : K)
    (rootOfFiber : aeval root fiber = 0) :
    aeval root (scanBits fiber 0 iterations.bits X) =
      root ^ (Nat.card F) ^ iterations := by
  have initial : ActsAs (K := K) fiber X 0 := by
    intro a _
    simp
  have selected := scan_bits_acts_as fiber 0 iterations.bits X 0 initial
  simpa [bits_weight_of_nat] using selected root rootOfFiber

end Cryptopals.SEAAtkinFrobeniusCache
