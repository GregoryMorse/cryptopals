import Rsa39AdaptiveSampler
import Mathlib.Data.Fintype.Card
import Mathlib.Probability.UniformOn
import Mathlib.Probability.HasLaw

/-!
The Challenge 39 witness sampler uses `random_below(candidate - 3)`, whose
bound is not a power of two. These counts cover every bound in the upper
half of its power-of-two mask range. Earlier exact-half counts are the
boundary case.
-/

namespace Cryptopals.Rsa39GeneralSampler

open Cryptopals.Rsa39ByteSampler
open Cryptopals.Rsa39BoundedSampler
open Cryptopals.Rsa39FirstPrimeLaw
open Cryptopals.Rsa39PrimeBudget
open MeasureTheory ProbabilityTheory

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

def upperRejectedWords (M bound : Nat) : Finset (Fin (2 * M)) :=
  Finset.univ.filter (fun word => bound ≤ word.val)

theorem upperRejectedWords_card (M bound : Nat)
    (hBound : bound ≤ 2 * M) :
    (upperRejectedWords M bound).card = 2 * M - bound := by
  have hAccepted :
      ((Finset.univ : Finset (Fin (2 * M))).filter
        (fun word => word.val < bound)).card = bound := by
    rw [← Fintype.card_subtype]
    exact Fintype.card_fin_lt_of_le hBound
  have hPartition := Finset.card_filter_add_card_filter_not
    (s := (Finset.univ : Finset (Fin (2 * M))))
    (p := fun word => word.val < bound)
  simp only [hAccepted, Finset.card_univ, Fintype.card_fin] at hPartition
  have hRejected :
      ((Finset.univ : Finset (Fin (2 * M))).filter
        (fun word => ¬ word.val < bound)).card =
        (upperRejectedWords M bound).card := by
    simp [upperRejectedWords]
  rw [hRejected] at hPartition
  omega

def rawUpperRejectedWords (H M bound : Nat) :
    Finset (Fin (H * (2 * M))) :=
  Finset.univ.filter (fun raw => bound ≤ raw.val % (2 * M))

theorem rawUpperRejectedWords_card (H M bound : Nat)
    (hM : 0 < M) (hBound : bound ≤ 2 * M) :
    (rawUpperRejectedWords H M bound).card =
      H * (2 * M - bound) := by
  have hEvent : rawUpperRejectedWords H M bound =
      (Finset.univ : Finset (Fin (H * (2 * M)))).filter
        (fun raw => maskedWord H M hM raw ∈
          upperRejectedWords M bound) := by
    ext raw
    simp [rawUpperRejectedWords, upperRejectedWords, maskedWord]
  rw [hEvent, raw_event_card, upperRejectedWords_card M bound hBound]

def rawUpperRejectedTable (H M bound : Nat) :
    Finset (Fin 256 → Fin (H * (2 * M))) :=
  Fintype.piFinset (fun _ => rawUpperRejectedWords H M bound)

theorem firstGood_none_iff_upper_table
    (H M bound : Nat)
    (draws : Fin 256 → Fin (H * (2 * M))) :
    firstGood (fun raw =>
      decide (raw.val % (2 * M) < bound))
        (List.ofFn draws) = none ↔
      draws ∈ rawUpperRejectedTable H M bound := by
  rw [firstGood_none_iff_all_rejected]
  constructor
  · intro h
    apply Fintype.mem_piFinset.mpr
    intro index
    have hRejected := h (draws index)
      (List.mem_ofFn.mpr ⟨index, rfl⟩)
    simpa [rawUpperRejectedWords] using hRejected
  · intro h candidate hMem
    obtain ⟨index, rfl⟩ := List.mem_ofFn.mp hMem
    have hRejected := Fintype.mem_piFinset.mp h index
    simpa [rawUpperRejectedWords] using hRejected

theorem rawUpperRejectedTable_card (H M bound : Nat)
    (hM : 0 < M) (hBound : bound ≤ 2 * M) :
    (rawUpperRejectedTable H M bound).card =
      (H * (2 * M - bound))^256 := by
  rw [rawUpperRejectedTable, Fintype.card_piFinset_const,
    rawUpperRejectedWords_card H M bound hM hBound]

/-- For any positive mask half-width M and any bound in [M, 2M], the
full 256-attempt rejection event occupies at most 2^-256 of uniform raw
tables. This includes all source Miller–Rabin witness sampler bounds. -/
theorem upper_bound_256_exhaustion_fraction
    (H M bound : Nat) (hM : 0 < M)
    (hLower : M ≤ bound) (hUpper : bound ≤ 2 * M) :
    2^256 * (rawUpperRejectedTable H M bound).card ≤
      Fintype.card (Fin 256 → Fin (H * (2 * M))) := by
  rw [rawUpperRejectedTable_card H M bound hM hUpper,
    Fintype.card_pi_const, Fintype.card_fin]
  have hLess : H * (2 * M - bound) ≤ H * M :=
    Nat.mul_le_mul_left H (by omega)
  have hPow := Nat.pow_le_pow_left hLess 256
  calc
    2^256 * (H * (2 * M - bound))^256 ≤
        2^256 * (H * M)^256 := Nat.mul_le_mul_left _ hPow
    _ = (H * (2 * M))^256 := by ring

theorem uniform_upper_bound_exhaustion_probability
    (H M bound : Nat) (hH : 0 < H) (hM : 0 < M)
    (hLower : M ≤ bound) (hUpper : bound ≤ 2 * M)
    [MeasurableSpace (Fin 256 → Fin (H * (2 * M)))]
    [MeasurableSingletonClass (Fin 256 → Fin (H * (2 * M)))] :
    (uniformOn (Set.univ : Set (Fin 256 → Fin (H * (2 * M))))).real
      (rawUpperRejectedTable H M bound : Set _) ≤
        (1 : ℝ) / 2^256 := by
  have hUniform := uniformOn_apply_finset
    (s := (Finset.univ : Finset (Fin 256 → Fin (H * (2 * M)))))
    (t := rawUpperRejectedTable H M bound)
  simp only [Finset.univ_inter, Finset.card_univ] at hUniform
  have hUniform' :
      uniformOn (Set.univ : Set (Fin 256 → Fin (H * (2 * M))))
        (rawUpperRejectedTable H M bound : Set _) =
          ((rawUpperRejectedTable H M bound).card : ENNReal) /
            Fintype.card (Fin 256 → Fin (H * (2 * M))) := by
    simpa using hUniform
  rw [measureReal_def, hUniform']
  simp only [ENNReal.toReal_div, ENNReal.toReal_natCast]
  have hNat := upper_bound_256_exhaustion_fraction
    H M bound hM hLower hUpper
  have hReal : (2 : ℝ)^256 *
      ((rawUpperRejectedTable H M bound).card : ℝ) ≤
        (Fintype.card (Fin 256 → Fin (H * (2 * M))) : ℝ) := by
    exact_mod_cast hNat
  have hTotalPos :
      (0 : ℝ) <
        (Fintype.card (Fin 256 → Fin (H * (2 * M))) : ℝ) := by
    rw [Fintype.card_pi_const, Fintype.card_fin]
    positivity
  apply (div_le_iff₀ hTotalPos).mpr
  calc
    ((rawUpperRejectedTable H M bound).card : ℝ) ≤
        (Fintype.card (Fin 256 → Fin (H * (2 * M))) : ℝ) / 2^256 :=
      (le_div_iff₀ (by positivity : (0 : ℝ) < 2^256)).mpr
        (by simpa [mul_comm] using hReal)
    _ = 1 / 2^256 *
        (Fintype.card (Fin 256 → Fin (H * (2 * M))) : ℝ) := by ring

theorem source_upper_bound_exhaustion_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (H M bound : Nat) (hH : 0 < H) (hM : 0 < M)
    (hLower : M ≤ bound) (hUpper : bound ≤ 2 * M)
    [MeasurableSpace (Fin 256 → Fin (H * (2 * M)))]
    [MeasurableSingletonClass (Fin 256 → Fin (H * (2 * M)))]
    (draws : Ω → Fin 256 → Fin (H * (2 * M)))
    (hLaw : HasLaw draws
      (uniformOn (Set.univ : Set (Fin 256 → Fin (H * (2 * M))))) P) :
    P.real {ω | firstGood
      (fun raw => decide (raw.val % (2 * M) < bound))
      (List.ofFn (draws ω)) = none} ≤
        (1 : ℝ) / 2^256 := by
  have hEvent :
      {ω | firstGood
        (fun raw => decide (raw.val % (2 * M) < bound))
        (List.ofFn (draws ω)) = none} =
        {ω | draws ω ∈ rawUpperRejectedTable H M bound} := by
    ext ω
    exact firstGood_none_iff_upper_table H M bound (draws ω)
  rw [hEvent]
  have hMeas : MeasurableSet
      (rawUpperRejectedTable H M bound :
        Set (Fin 256 → Fin (H * (2 * M)))) :=
    (Set.toFinite _).measurableSet
  have hTransfer :
      P {ω | draws ω ∈ rawUpperRejectedTable H M bound} =
        uniformOn (Set.univ : Set (Fin 256 → Fin (H * (2 * M))))
          (rawUpperRejectedTable H M bound : Set _) := by
    exact hLaw.measure_eq
      (p := fun table => table ∈ rawUpperRejectedTable H M bound) hMeas
  rw [measureReal_def, hTransfer]
  exact uniform_upper_bound_exhaustion_probability
    H M bound hH hM hLower hUpper

/-- Every generated 1024-bit candidate's Miller–Rabin witness range is in
the upper half of one of the two possible 128-byte mask ranges. The source
uses the `candidate - 3` bound to sample bases from `2` through
`candidate - 2`. -/
theorem witness_bound_upper_half (core : Fin (2^1022)) :
    ∃ M : Nat,
      (M = 2^1022 ∨ M = 2^1023) ∧
      M ≤ candidate core - 3 ∧
      candidate core - 3 < 2 * M := by
  have hCandidate := candidate_in_range core
  have hLower : 2^1022 ≤ candidate core - 3 := by
    have hGap : 2^1022 + 3 ≤ 2^1023 := by decide
    omega
  by_cases hSmall : candidate core - 3 < 2^1023
  · refine ⟨2^1022, Or.inl rfl, hLower, ?_⟩
    have hDouble : 2 * 2^1022 = 2^1023 := by decide
    omega
  · refine ⟨2^1023, Or.inr rfl, by omega, ?_⟩
    have hDouble : 2 * 2^1023 = 2^1024 := by decide
    omega

end Cryptopals.Rsa39GeneralSampler
