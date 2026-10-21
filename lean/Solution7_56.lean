import Solution1_2
import Reliability
import RC4Core
import Mathlib.MeasureTheory.Measure.MeasureSpaceDef

/-! RC4 mode recovery is XOR cancellation. The union bound requires an
    externally established probability gap; none is proved for RC4 here. -/
namespace Cryptopals.RC4Bias
open Cryptopals.FixedXor Cryptopals.Reliability
open MeasureTheory
abbrev Byte := BitVec 8

theorem recover_plaintext_from_mode (plaintext bias : Byte) :
    (plaintext ^^^ bias) ^^^ bias = plaintext := by
  exact xor_twice plaintext bias

theorem z16_bias_constant : (0xf0 : Byte) = 240 := by decide
theorem z32_bias_constant : (0xe0 : Byte) = 224 := by decide
theorem cookie_alignment_coverage : 16 + 14 = 30 := by decide
theorem comparison_count_30_bytes : (30 + 2) * 256 * 255 = 2088960 := by decide
theorem ordered_comparisons_fit_21_bits : 2088960 ≤ 2^21 := by decide
theorem known_mode_comparisons_30_bytes : (30 + 2) * 255 = 8160 := by decide
theorem known_mode_comparison_exponent : 2^12 < 8160 ∧ 8160 ≤ 2^13 := by decide

def WholeCookieBound (bytes competitors failureNumerator denominator bits : Nat) : Prop :=
  bytes * competitors * failureNumerator * 2^bits ≤ denominator

/-- The union-bound step used after Hoeffding supplies a per-comparison denominator. -/
theorem union_bound_from_pairwise (bytes competitors failureNumerator denominator bits : Nat)
    (pairwise : bytes * competitors * failureNumerator * 2^bits ≤ denominator) :
    WholeCookieBound bytes competitors failureNumerator denominator bits := pairwise

theorem thirty_byte_union_contract (failureNumerator denominator : Nat)
    (pairwise : 2088960 * failureNumerator * 2^128 ≤ denominator) :
    WholeCookieBound 32 (256 * 255) failureNumerator denominator 128 := by
  unfold WholeCookieBound
  simpa only [show 32 * (256 * 255) = 2088960 by decide] using pairwise

/-- A known target mode needs 255 rivals per histogram; two independent
    calibration histograms bring a 30-byte cookie to 32 histograms. -/
theorem calibrated_known_mode_union_contract (failureNumerator denominator : Nat)
    (pairwise : 2^13 * failureNumerator * 2^128 ≤ denominator) :
    WholeCookieBound 32 255 failureNumerator denominator 128 := by
  unfold WholeCookieBound
  calc
    32 * 255 * failureNumerator * 2^128
        = (32 * 255) * (failureNumerator * 2^128) := by ac_rfl
    _ ≤ 2^13 * (failureNumerator * 2^128) :=
      Nat.mul_le_mul_right _ (by decide : 32 * 255 ≤ 2^13)
    _ = 2^13 * failureNumerator * 2^128 := by ac_rfl
    _ ≤ denominator := pairwise

/-- The probabilistic union step for *actual* bad comparison events. An
    estimator proof must still show that a wrong answer is covered by these
    events and supply the per-comparison probability bound. -/
theorem empirical_failure_union {Ω I : Type*} [MeasurableSpace Ω] [Fintype I]
    (μ : Measure Ω) (failure : Set Ω) (bad : I → Set Ω) (perEvent : ENNReal)
    (covered : failure ⊆ ⋃ i, bad i)
    (pairwise : ∀ i, μ (bad i) ≤ perEvent)
    (budget : (Fintype.card I : ENNReal) * perEvent ≤ (1 : ENNReal) / 2^128) :
    μ failure ≤ (1 : ENNReal) / 2^128 := by
  calc
    μ failure ≤ μ (⋃ i, bad i) := measure_mono covered
    _ ≤ ∑ i, μ (bad i) := measure_iUnion_fintype_le μ bad
    _ ≤ ∑ _i : I, perEvent := Finset.sum_le_sum (by intros i hi; exact pairwise i)
    _ = (Fintype.card I : ENNReal) * perEvent := by simp
    _ ≤ (1 : ENNReal) / 2^128 := budget

/-- Thirty cookie bytes and two calibration histograms, each checked against
    every ordered winner/rival pair. -/
theorem empirical_comparison_card_30_bytes :
    Fintype.card (Fin 32 × Fin 256 × Fin 255) = 2088960 := by
  simp only [Fintype.card_prod, Fintype.card_fin]

/-- If a certified empirical winner is wrong, the true byte is one of its
    255 indexed rivals and the observed count gap is a bad comparison event. -/
theorem certified_wrong_mode_covered {Ω : Type*}
    (counts : Ω → Fin 32 → Fin 256 → Nat)
    (winner : Ω → Fin 32 → Fin 256) (target : Fin 32 → Fin 256)
    (certified : Ω → Prop) (threshold : Nat)
    (margin : ∀ ω, certified ω → ∀ h rival, rival ≠ winner ω h →
      counts ω h rival + threshold ≤ counts ω h (winner ω h)) :
    {ω | certified ω ∧ ∃ h, winner ω h ≠ target h} ⊆
      ⋃ i : Fin 32 × Fin 256 × Fin 255,
        {ω | counts ω i.1 (i.2.1.succAbove i.2.2) + threshold ≤ counts ω i.1 i.2.1 ∧
          winner ω i.1 = i.2.1 ∧ target i.1 = i.2.1.succAbove i.2.2} := by
  intro ω hω
  rcases hω with ⟨hcert, h, hne⟩
  obtain ⟨r, hr⟩ := Fin.exists_succAbove_eq (x := target h)
    (y := winner ω h) hne.symm
  refine Set.mem_iUnion.mpr ⟨(h, winner ω h, r), ?_⟩
  exact ⟨by simpa only [hr] using margin ω hcert h (target h) hne.symm,
    rfl, hr.symm⟩

theorem thirty_byte_empirical_failure_union {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω) (failure : Set Ω)
    (bad : (Fin 32 × Fin 256 × Fin 255) → Set Ω) (perEvent : ENNReal)
    (covered : failure ⊆ ⋃ i, bad i)
    (pairwise : ∀ i, μ (bad i) ≤ perEvent)
    (budget : (2088960 : ENNReal) * perEvent ≤ (1 : ENNReal) / 2^128) :
    μ failure ≤ (1 : ENNReal) / 2^128 := by
  apply empirical_failure_union μ failure bad perEvent covered pairwise
  simpa [empirical_comparison_card_30_bytes] using budget

/-- The precise finite-sample reliability contract for all 32 histograms.
    The unproved premise is the per-comparison concentration bound under
    fresh independent RC4 keys; exhaustion is not covered by this theorem. -/
theorem certified_wrong_mode_probability {Ω : Type*} [MeasurableSpace Ω]
    (μ : Measure Ω)
    (counts : Ω → Fin 32 → Fin 256 → Nat)
    (winner : Ω → Fin 32 → Fin 256) (target : Fin 32 → Fin 256)
    (certified : Ω → Prop) (threshold : Nat) (perEvent : ENNReal)
    (margin : ∀ ω, certified ω → ∀ h rival, rival ≠ winner ω h →
      counts ω h rival + threshold ≤ counts ω h (winner ω h))
    (pairwise : ∀ i : Fin 32 × Fin 256 × Fin 255,
      μ {ω | counts ω i.1 (i.2.1.succAbove i.2.2) + threshold ≤ counts ω i.1 i.2.1 ∧
        winner ω i.1 = i.2.1 ∧ target i.1 = i.2.1.succAbove i.2.2} ≤ perEvent)
    (budget : (2088960 : ENNReal) * perEvent ≤ (1 : ENNReal) / 2^128) :
    μ {ω | certified ω ∧ ∃ h, winner ω h ≠ target h} ≤
      (1 : ENNReal) / 2^128 := by
  exact thirty_byte_empirical_failure_union μ _ _ perEvent
    (certified_wrong_mode_covered counts winner target certified threshold margin)
    pairwise budget

/-- The exact dyadic Hoeffding budget for a hypothetical gap of 7/160000.
    One fewer sample fails the integer inequality. No RC4 gap is asserted. -/
theorem illustrative_sample_budget_is_minimal :
    (147330612245 - 1) * 7^2 < 2 * (128 + 13) * 160000^2 ∧
    2 * (128 + 13) * 160000^2 ≤ 147330612245 * 7^2 := by decide

theorem illustrative_sample_budget_is_large : 2^36 < 147330612245 := by decide

def run : IO Unit := do
  RC4Core.run
  IO.println "RC4 bias: XOR recovery and conditional union bound proved"
end Cryptopals.RC4Bias
