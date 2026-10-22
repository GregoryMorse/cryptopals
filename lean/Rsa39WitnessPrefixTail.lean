import Rsa39CursorOutputLaw
import Rsa39AdaptiveTail

/-!
Compose eighty adaptive source witness calls. Each continuation prefix must
be a measurable event of the already consumed bytes, and its next source
call must be exactly the bounded sampler modeled in `Rsa39CursorOutputLaw`.
The concrete prime/key controller still has to supply those trace facts.
-/

namespace Cryptopals.Rsa39WitnessPrefixTail

open Cryptopals.Rsa39CursorOutputLaw
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39FreshOffset
open Cryptopals.Rsa39AdaptiveTail
open MeasureTheory ProbabilityTheory

theorem adaptive_prefix_tail_on
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (passingPrefix : Nat → Set Ω) (count : Nat) (ratio : ℝ)
    (hRatio : 0 ≤ ratio)
    (hStep : ∀ k < count,
      P.real (passingPrefix (k + 1)) ≤
        ratio * P.real (passingPrefix k)) :
    P.real (passingPrefix count) ≤
      ratio^count * P.real (passingPrefix 0) := by
  have hAll : ∀ k ≤ count,
      P.real (passingPrefix k) ≤
        ratio^k * P.real (passingPrefix 0) := by
    intro k
    induction k with
    | zero => simp
    | succ k ih =>
        intro hk
        calc
          P.real (passingPrefix (k + 1)) ≤
              ratio * P.real (passingPrefix k) := hStep k (by omega)
          _ ≤ ratio * (ratio^k * P.real (passingPrefix 0)) :=
            mul_le_mul_of_nonneg_left (ih (by omega)) hRatio
          _ = ratio^(k + 1) * P.real (passingPrefix 0) := by
            rw [pow_succ]
            ring
  exact hAll count le_rfl

theorem eighty_adaptive_witness_prefix_tail
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (passingPrefix : Nat → Set Ω)
    (selected : Nat → Ω → Choice)
    (position modulus width H M : Nat → Choice → Nat)
    (hRaw : ∀ k < 80, ∀ index,
      256^(width k index) = H k index * (2 * M k index))
    (hMask : ∀ k < 80, ∀ index,
      2^(Nat.size (modulus k index - 3)) = 2 * M k index)
    (hH : ∀ k < 80, ∀ index, 0 < H k index)
    (hM : ∀ k < 80, ∀ index, 0 < M k index)
    (hBound : ∀ k < 80, ∀ index,
      modulus k index - 3 ≤ 2 * M k index)
    (hPositive : ∀ k < 80, ∀ index,
      0 < modulus k index - 3)
    (hQuarter : ∀ k < 80, ∀ index,
      4 * (passingSamples (modulus k index)).card ≤
        modulus k index - 3)
    (hPrefixCurrent : ∀ k < 80, ∀ index,
      ∃ pastEvent : Set (Finset.range (position k index) → Fin 256),
        MeasurableSet pastEvent ∧
        ({ω | selected k ω = index} ∩ passingPrefix k) =
          pastBytes bytes (position k index) ⁻¹' pastEvent)
    (hNext : ∀ k < 80,
      passingPrefix (k + 1) =
        ⋃ index : Choice,
          ({ω | selected k ω = index} ∩ passingPrefix k) ∩
            {ω | ∃ value,
              (sampleLoop (modulus k index - 3) (width k index)
                (fun byte => bytes byte ω) 256
                (position k index)).1 = some value ∧
              witnessPass (modulus k index) (2 + value) = true}) :
    P.real (passingPrefix 80) ≤
      (1 : ℝ) / 2^160 * P.real (passingPrefix 0) := by
  have hStep : ∀ k < 80,
      P.real (passingPrefix (k + 1)) ≤
        ((1 : ℝ) / 4) * P.real (passingPrefix k) := by
    intro k hk
    rw [hNext k hk]
    exact stopped_source_one_witness_pass_probability_on
      P bytes hIndependent hMeasurable hUniform
      (selected k) (position k) (modulus k) (width k)
      (H k) (M k) (passingPrefix k)
      (hRaw k hk) (hMask k hk)
      (hH k hk) (hM k hk) (hBound k hk)
      (hPositive k hk) (hQuarter k hk)
      (hPrefixCurrent k hk)
  have hTail := adaptive_prefix_tail_on
    P passingPrefix 80 ((1 : ℝ) / 4) (by norm_num) hStep
  have hPow : ((1 : ℝ) / 4)^80 = 1 / 2^160 := by
    norm_num [div_pow, show (4 : ℝ) = 2^2 by norm_num, ← pow_mul]
  rw [hPow] at hTail
  exact hTail

end Cryptopals.Rsa39WitnessPrefixTail
