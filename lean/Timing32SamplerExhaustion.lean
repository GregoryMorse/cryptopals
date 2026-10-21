import Timing32FixtureEntropy
import Timing32UniformWord
import Mathlib.Probability.HasLaw
import Mathlib.Probability.Independence.Basic

/-! A source-shaped characterization of the bounded four-byte rejection
sampler's no-answer branch. The probability of that event still requires the
IID uniform-word premise and a product-probability theorem. -/
namespace Cryptopals.NoisyTiming
open Cryptopals.FixedXor Cryptopals.SingleByteXor
open MeasureTheory ProbabilityTheory
open scoped ENNReal

theorem fixture_below_none_iff_all_rejected
    (stream : List Byte) (offset bound tries : Nat) :
    fixtureBelow stream offset bound tries = none ↔
      ∀ i < tries,
        ¬ fixtureWord32 (fixtureRead stream (offset + 4 * i) 4) <
          2 ^ 32 - 2 ^ 32 % bound := by
  induction tries generalizing offset with
  | zero => simp [fixtureBelow]
  | succ remaining ih =>
    by_cases accepted : fixtureWord32 (fixtureRead stream offset 4) <
        2 ^ 32 - 2 ^ 32 % bound
    · constructor
      · intro h
        rw [fixture_below_first stream offset bound remaining accepted] at h
        cases h
      · intro all
        have hzero : fixtureWord32 (fixtureRead stream (offset + 4 * 0) 4) <
            2 ^ 32 - 2 ^ 32 % bound := by simpa using accepted
        exact False.elim ((all 0 (by omega)) hzero)
    · simp only [fixtureBelow, accepted, ↓reduceIte]
      rw [ih (offset + 4)]
      constructor
      · intro rest i hi
        cases i with
        | zero => simpa using accepted
        | succ j =>
          have h := rest j (by omega)
          simpa [Nat.mul_add, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]
            using h
      · intro all j hj
        have h := all (j + 1) (by omega)
        simpa [Nat.mul_add, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]
          using h

/-- Under independent 32-bit words and the per-word rejection bound, all
256 attempts reject with probability at most `2^-256`. -/
theorem bounded_sampler_exhaustion_of_independent_words
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω)
    (words : Fin 256 → Ω → Nat) (bound : Nat)
    (independent : iIndepFun words P)
    (small : ∀ i, P {ω | ¬ words i ω < 2 ^ 32 - 2 ^ 32 % bound} ≤
      (1 / 2 : ENNReal)) :
    P (⋂ i : Fin 256, {ω | ¬ words i ω < 2 ^ 32 - 2 ^ 32 % bound}) ≤
      (1 / 2 : ENNReal) ^ 256 := by
  have product := independent.measure_inter_preimage_eq_mul
    (Finset.univ : Finset (Fin 256))
    (sets := fun _ => {word : Nat | ¬ word < 2 ^ 32 - 2 ^ 32 % bound})
    (by intro _ _; measurability)
  simp only [Finset.mem_univ, Set.iInter_true, Set.preimage_ofPred_eq] at product
  calc
    P (⋂ i : Fin 256, {ω | ¬ words i ω < 2 ^ 32 - 2 ^ 32 % bound}) =
        ∏ i : Fin 256,
          P {ω | ¬ words i ω < 2 ^ 32 - 2 ^ 32 % bound} := by
            simpa using product
    _ ≤ ∏ _i : Fin 256, (1 / 2 : ENNReal) := by
      gcongr
      exact small _
    _ = (1 / 2 : ENNReal) ^ 256 := by simp

theorem bounded_sampler_exhaustion_of_uniform_words
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω)
    (words : Fin 256 → Ω → Nat) (bound : Nat)
    (positive : 0 < bound) (small : bound ≤ 8001)
    (independent : iIndepFun words P)
    (uniform : ∀ i, HasLaw (words i)
      (uniformOn (NoisyTimingBudget.wordSpace : Set Nat)) P) :
    P (⋂ i : Fin 256, {ω | ¬ words i ω < 2 ^ 32 - 2 ^ 32 % bound}) ≤
      (1 / 2 : ENNReal) ^ 256 := by
  apply bounded_sampler_exhaustion_of_independent_words P words bound independent
  intro i
  have heq : P {ω | ¬ words i ω < 2 ^ 32 - 2 ^ 32 % bound} =
      uniformOn (NoisyTimingBudget.wordSpace : Set Nat)
        {word : Nat | ¬ word < 2 ^ 32 - 2 ^ 32 % bound} := by
    exact (uniform i).measure_eq (p := fun word : Nat =>
      ¬ word < 2 ^ 32 - 2 ^ 32 % bound) (by measurability)
  exact heq.trans_le
    (NoisyTimingBudget.uniform_word_rejection_half bound positive small)

theorem fixture_below_exhaustion_of_uniform_stream
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω)
    (stream : Ω → List Byte) (offset bound : Nat)
    (positive : 0 < bound) (small : bound ≤ 8001)
    (independent : iIndepFun (fun i : Fin 256 => fun ω =>
      fixtureWord32 (fixtureRead (stream ω) (offset + 4 * i.val) 4)) P)
    (uniform : ∀ i : Fin 256,
      HasLaw (fun ω => fixtureWord32
        (fixtureRead (stream ω) (offset + 4 * i.val) 4))
        (uniformOn (NoisyTimingBudget.wordSpace : Set Nat)) P) :
    P {ω | fixtureBelow (stream ω) offset bound 256 = none} ≤
      (1 / 2 : ENNReal) ^ 256 := by
  have event : {ω | fixtureBelow (stream ω) offset bound 256 = none} =
      ⋂ i : Fin 256, {ω | ¬ fixtureWord32
        (fixtureRead (stream ω) (offset + 4 * i.val) 4) <
        2 ^ 32 - 2 ^ 32 % bound} := by
    ext ω
    simp only [Set.mem_ofPred_eq, Set.mem_iInter]
    rw [fixture_below_none_iff_all_rejected]
    constructor
    · intro all i
      exact all i.val i.isLt
    · intro all i hi
      exact all ⟨i, hi⟩
  rw [event]
  exact bounded_sampler_exhaustion_of_uniform_words P
    (fun i ω => fixtureWord32
      (fixtureRead (stream ω) (offset + 4 * i.val) 4))
    bound positive small independent uniform

end Cryptopals.NoisyTiming
