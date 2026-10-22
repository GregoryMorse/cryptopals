import Rsa39SamplerCallSchedule
import Mathlib.Probability.UniformOn
import Mathlib.Probability.HasLaw

/-! Uniform finite-table probability for one bounded Challenge 39 sampler
call. Independence of successive OS blocks remains a named input law. -/

namespace Cryptopals.Rsa39SamplerProbability

open Cryptopals.Rsa39BoundedSampler
open Cryptopals.Rsa39FirstPrimeLaw
open ProbabilityTheory MeasureTheory
open scoped ENNReal

abbrev RawTable (H M : Nat) := Fin 256 → Fin (H * (2 * M))

def exhausted (H M : Nat) : Set (RawTable H M) :=
  {draws | firstGood (rawMaskGood H M) (List.ofFn draws) = none}

theorem uniform_exhausted
    (H M : Nat) (hH : 0 < H) (hM : 0 < M)
    [MeasurableSpace (RawTable H M)]
    [MeasurableSingletonClass (RawTable H M)] :
    uniformOn (Set.univ : Set (RawTable H M)) (exhausted H M) =
      (1 / 2 : ENNReal)^256 := by
  classical
  let bad : Finset (RawTable H M) :=
    Finset.univ.filter (fun draws =>
      firstGood (rawMaskGood H M) (List.ofFn draws) = none)
  have hEvent : exhausted H M = (bad : Set (RawTable H M)) := by
    ext draws
    simp only [exhausted, bad, Set.mem_ofPred_eq,
      Finset.mem_coe, Finset.mem_filter, Finset.mem_univ, true_and]
  rw [hEvent]
  have hUniform := uniformOn_apply_finset
    (s := (Finset.univ : Finset (RawTable H M))) (t := bad)
  simp only [Finset.univ_inter, Finset.card_univ] at hUniform
  have hUniform' : uniformOn Set.univ (bad : Set (RawTable H M)) =
      (bad.card : ENNReal) / Fintype.card (RawTable H M) := by
    simpa using hUniform
  rw [hUniform']
  have hCard : bad.card = (H * M)^256 :=
    raw_256_exhaustion_count H M hM
  rw [hCard, Fintype.card_pi_const, Fintype.card_fin]
  have hTotal : H * (2 * M) = 2 * (H * M) := by ring
  rw [hTotal, mul_pow]
  have hPositive : (H * M : ENNReal) ≠ 0 := by
    exact_mod_cast Nat.mul_pos hH hM |>.ne'
  simp only [Nat.cast_pow, Nat.cast_mul]
  rw [← mul_pow]
  have hPow : ((H * M : ENNReal)^256) /
      ((↑(2 : Nat) : ENNReal) * (H * M))^256 =
        ((H * M : ENNReal) / ((↑(2 : Nat) : ENNReal) * (H * M)))^256 := by
    rw [div_eq_mul_inv, div_eq_mul_inv, ENNReal.inv_pow]
    simp only [mul_pow]
  rw [hPow]
  congr 1
  calc
    (H * M : ENNReal) / (2 * (H * M)) =
        (1 * (H * M)) / (2 * (H * M)) := by simp
    _ = 1 / 2 :=
      ENNReal.mul_div_mul_right 1 2 hPositive (by finiteness)

theorem source_exhausted_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (H M : Nat) (hH : 0 < H) (hM : 0 < M)
    [MeasurableSpace (RawTable H M)]
    [MeasurableSingletonClass (RawTable H M)]
    (raw : Ω → RawTable H M)
    (hLaw : HasLaw raw
      (uniformOn (Set.univ : Set (RawTable H M))) P) :
    P.real {ω | raw ω ∈ exhausted H M} =
      (1 : ℝ) / 2^256 := by
  have hMeas : MeasurableSet (exhausted H M) := by
    exact (Set.toFinite (exhausted H M)).measurableSet
  have hTransfer : P {ω | raw ω ∈ exhausted H M} =
      uniformOn (Set.univ : Set (RawTable H M)) (exhausted H M) := by
    exact hLaw.measure_eq (p := fun draws => draws ∈ exhausted H M) hMeas
  rw [measureReal_def, hTransfer, uniform_exhausted H M hH hM]
  norm_num [ENNReal.toReal_pow]

end Cryptopals.Rsa39SamplerProbability
