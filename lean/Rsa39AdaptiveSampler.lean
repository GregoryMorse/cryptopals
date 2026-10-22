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

open Cryptopals.Rsa39AdaptiveTail
open Cryptopals.Rsa39BoundedSampler
open Cryptopals.Rsa39FirstPrimeLaw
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

/-- Mix a conditional failure bound over the realized sampler limit while
retaining an arbitrary earlier-history event. This is the form used at each
attempt of a call whose limit was chosen from previous observations. -/
theorem finite_adaptive_bound_on
    {Ω B : Type*} [MeasurableSpace Ω] [Fintype B]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bound : Ω → B) (current failure : Set Ω) (epsilon : ℝ)
    (hFiber : ∀ b, MeasurableSet {ω | bound ω = b})
    (hCurrent : MeasurableSet current)
    (hConditional : ∀ b,
      P.real ({ω | bound ω = b} ∩ failure) ≤
        epsilon * P.real ({ω | bound ω = b} ∩ current)) :
    P.real failure ≤ epsilon * P.real current := by
  classical
  let fiber : B → Set Ω := fun b => {ω | bound ω = b}
  have hCoverFailure : (⋃ b, fiber b ∩ failure) = failure := by
    ext ω
    simp [fiber]
  have hCoverCurrent : (⋃ b, fiber b ∩ current) = current := by
    ext ω
    simp [fiber]
  have hDisjoint : Pairwise
      (fun a b => Disjoint (fiber a ∩ current) (fiber b ∩ current)) := by
    intro a b hab
    apply Set.disjoint_left.mpr
    intro ω ha hb
    exact hab (ha.1.symm.trans hb.1)
  have hSum : (∑ b, P.real (fiber b ∩ current)) =
      P.real current := by
    have hMeasure := measureReal_iUnion_fintype
      (μ := P) hDisjoint (fun b => (hFiber b).inter hCurrent)
    rw [hCoverCurrent] at hMeasure
    exact hMeasure.symm
  calc
    P.real failure = P.real (⋃ b, fiber b ∩ failure) :=
      by rw [hCoverFailure]
    _ ≤ ∑ b, P.real (fiber b ∩ failure) :=
      measureReal_iUnion_fintype_le _
    _ ≤ ∑ b, epsilon * P.real (fiber b ∩ current) :=
      Finset.sum_le_sum (fun b _ => hConditional b)
    _ = epsilon * P.real current := by rw [← Finset.mul_sum, hSum]

def samplerFailurePrefix {Ω : Type*}
    (rejected : Ω → Fin 256 → Prop) (count : Nat) : Set Ω :=
  {ω | ∀ draw : Fin 256, draw.val < count → rejected ω draw}

theorem sampler_prefix_zero {Ω : Type*}
    (rejected : Ω → Fin 256 → Prop) :
    samplerFailurePrefix rejected 0 = Set.univ := by
  ext ω
  simp [samplerFailurePrefix]

/-- The full rejection prefix is exactly the `firstGood = none` branch
used by both host samplers. -/
theorem sampler_full_prefix_iff_firstGood_none
    {Ω Candidate : Type*}
    (draws : Ω → Fin 256 → Candidate) (good : Candidate → Bool)
    (ω : Ω) :
    ω ∈ samplerFailurePrefix
      (fun state index => good (draws state index) = false) 256 ↔
        firstGood good (List.ofFn (draws ω)) = none := by
  rw [firstGood_none_iff_all_rejected]
  constructor
  · intro h candidate hMem
    obtain ⟨index, rfl⟩ := List.mem_ofFn.mp hMem
    exact h index index.isLt
  · intro h index _
    exact h (draws ω index) (List.mem_ofFn.mpr ⟨index, rfl⟩)

/-- Full exhaustion of the source's 256-attempt sampler from a fresh-draw
half-rejection law on every realized limit and every rejection prefix. -/
theorem sampler_exhaustion_from_fresh_draws
    {Ω B : Type*} [MeasurableSpace Ω] [Fintype B]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bound : Ω → B) (rejected : Ω → Fin 256 → Prop)
    (hFiber : ∀ b, MeasurableSet {ω | bound ω = b})
    (hPrefixMeas : ∀ k, MeasurableSet (samplerFailurePrefix rejected k))
    (hFresh : ∀ k (_hk : k < 256) b,
      P.real ({ω | bound ω = b} ∩
        samplerFailurePrefix rejected (k + 1)) ≤
          ((1 : ℝ) / 2) *
            P.real ({ω | bound ω = b} ∩
              samplerFailurePrefix rejected k)) :
    P.real (samplerFailurePrefix rejected 256) ≤
      (1 : ℝ) / 2^256 := by
  have hStep : ∀ k < 256,
      P.real (samplerFailurePrefix rejected (k + 1)) ≤
        ((1 : ℝ) / 2) *
          P.real (samplerFailurePrefix rejected k) := by
    intro k hk
    exact finite_adaptive_bound_on P bound
      (samplerFailurePrefix rejected k)
      (samplerFailurePrefix rejected (k + 1))
      ((1 : ℝ) / 2) hFiber (hPrefixMeas k)
      (hFresh k hk)
  have hTail := adaptive_prefix_tail P
    (samplerFailurePrefix rejected) 256 ((1 : ℝ) / 2)
    (by positivity) (sampler_prefix_zero rejected) hStep
  simpa [div_pow] using hTail

end Cryptopals.Rsa39AdaptiveSampler
