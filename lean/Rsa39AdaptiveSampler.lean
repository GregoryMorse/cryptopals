import Rsa39AdaptiveTail
import Mathlib.MeasureTheory.Measure.Real

/-!
The bounded sampler's mask limit can depend on previously drawn candidates.
This finite-mixture lemma shows that a uniform *conditional* exhaustion law
for every realized limit still gives the same unconditional `2^-256` bound;
the number of possible limits does not enter the budget. The fresh-stream
conditional law itself remains a source-level obligation.
-/

namespace Cryptopals.Rsa39AdaptiveSampler

open MeasureTheory

theorem finite_adaptive_bound
    {Ω B : Type*} [MeasurableSpace Ω] [Fintype B]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bound : Ω → B) (failure : Set Ω) (epsilon : ℝ)
    (hFiber : ∀ b, MeasurableSet {ω | bound ω = b})
    (hConditional : ∀ b,
      P.real ({ω | bound ω = b} ∩ failure) ≤
        epsilon * P.real {ω | bound ω = b}) :
    P.real failure ≤ epsilon := by
  classical
  let fiber : B → Set Ω := fun b => {ω | bound ω = b}
  have hCover : (⋃ b, fiber b ∩ failure) = failure := by
    ext ω
    simp [fiber]
  have hPartition : (⋃ b, fiber b) = Set.univ := by
    ext ω
    simp [fiber]
  have hDisjoint : Pairwise (fun a b => Disjoint (fiber a) (fiber b)) := by
    intro a b hab
    apply Set.disjoint_left.mpr
    intro ω ha hb
    exact hab (ha.symm.trans hb)
  have hSum : (∑ b, P.real (fiber b)) = 1 := by
    have hMeasure := measureReal_iUnion_fintype
      (μ := P) hDisjoint (fun b => hFiber b)
    rw [hPartition] at hMeasure
    simpa [measureReal_def] using hMeasure.symm
  calc
    P.real failure = P.real (⋃ b, fiber b ∩ failure) := by rw [hCover]
    _ ≤ ∑ b, P.real (fiber b ∩ failure) :=
      measureReal_iUnion_fintype_le _
    _ ≤ ∑ b, epsilon * P.real (fiber b) :=
      Finset.sum_le_sum (fun b _ => hConditional b)
    _ = epsilon := by rw [← Finset.mul_sum, hSum, mul_one]

theorem sampler_call_from_adaptive_bound
    {Ω B : Type*} [MeasurableSpace Ω] [Fintype B]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bound : Ω → B) (failure : Set Ω)
    (hFiber : ∀ b, MeasurableSet {ω | bound ω = b})
    (hConditional : ∀ b,
      P.real ({ω | bound ω = b} ∩ failure) ≤
        ((1 : ℝ) / 2^256) * P.real {ω | bound ω = b}) :
    P.real failure ≤ (1 : ℝ) / 2^256 :=
  finite_adaptive_bound P bound failure ((1 : ℝ) / 2^256)
    hFiber hConditional

end Cryptopals.Rsa39AdaptiveSampler
