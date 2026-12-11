import Fault66FiniteProductMeasure
import Mathlib.Probability.ConditionalProbability

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! An arbitrary event on prior data may include previous source words and
the shared output function. Conditioning on that event and admission of the
fresh independent coordinate leaves the latter uniform on its admitted set.
The host-specific identification of a reached history with such an event is
separate. -/
namespace Cryptopals.FiniteAdaptiveNextUniform

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66FiniteProductMeasure
open scoped ENNReal

theorem reached_prior_uniform_next
    {Past Next : Type*} [Fintype Past] [Fintype Next]
    [MeasurableSpace (Past × Next)]
    [MeasurableSingletonClass (Past × Next)]
    [MeasurableSpace Next] [MeasurableSingletonClass Next]
    (reached : Finset Past) (admitted : Finset Next)
    (reachedPositive : 0 < reached.card) :
    ((uniformOn (Set.univ : Set (Past × Next)))[|
      (reached.product admitted : Set (Past × Next))]).map Prod.snd =
        uniformOn (admitted : Set Next) := by
  classical
  let fiber : Finset (Past × Next) := reached.product admitted
  have fiberMeasurable : MeasurableSet (fiber : Set (Past × Next)) :=
    Finset.measurableSet _
  have conditional :
      (uniformOn (Set.univ : Set (Past × Next)))[|
        (fiber : Set (Past × Next))] =
          uniformOn (fiber : Set (Past × Next)) := by
    change (Measure.count[|Set.univ])[|(fiber : Set (Past × Next))] =
      Measure.count[|(fiber : Set (Past × Next))]
    rw [cond_cond_eq_cond_inter MeasurableSet.univ fiberMeasurable Measure.count]
    simp
  change ((uniformOn (Set.univ : Set (Past × Next)))[|
      (fiber : Set (Past × Next))]).map Prod.snd = _
  rw [conditional]
  apply Measure.ext_of_singleton
  intro value
  rw [Measure.map_apply
    (measurable_of_countable (Prod.snd : Past × Next → Next))
    (measurableSet_singleton value)]
  by_cases admittedValue : value ∈ admitted
  · have singletonIncluded : reached.product ({value} : Finset Next) ⊆ fiber := by
      intro pair member
      obtain ⟨prior, current⟩ := pair
      obtain ⟨priorMem, currentMem⟩ := Finset.mem_product.mp member
      have currentEq : current = value := Finset.mem_singleton.mp currentMem
      exact Finset.mem_product.mpr ⟨priorMem, currentEq ▸ admittedValue⟩
    have intersectionEq :
        (fiber : Set (Past × Next)) ∩
          (Prod.snd ⁻¹' ({value} : Set Next)) =
        (reached.product ({value} : Finset Next) : Set (Past × Next)) := by
      ext ⟨prior, current⟩
      simp only [Set.mem_inter_iff, Set.mem_preimage, Set.mem_singleton_iff,
        Finset.mem_coe]
      dsimp only [fiber]
      constructor
      · rintro ⟨inFiber, currentEq⟩
        have priorMem := (Finset.mem_product.mp inFiber).1
        exact Finset.mem_product.mpr
          ⟨priorMem, Finset.mem_singleton.mpr currentEq⟩
      · intro member
        have parts := Finset.mem_product.mp member
        have currentEq := Finset.mem_singleton.mp parts.2
        exact ⟨Finset.mem_product.mpr
          ⟨parts.1, currentEq ▸ admittedValue⟩, currentEq⟩
    have admittedIntersection : (admitted : Set Next) ∩ {value} = {value} := by
      ext current
      simp [admittedValue]
    rw [uniformOn, cond_apply fiberMeasurable, intersectionEq]
    rw [uniformOn, cond_apply (Finset.measurableSet admitted),
      admittedIntersection]
    have pairCount :
        Measure.count
          (reached.product ({value} : Finset Next) : Set (Past × Next)) =
          reached.card := by
      rw [Measure.count_apply_finset]
      simp
    have fiberCount : Measure.count (fiber : Set (Past × Next)) =
        reached.card * admitted.card := by
      rw [Measure.count_apply_finset]
      simp [fiber]
    have admittedCount : Measure.count (admitted : Set Next) =
        admitted.card := Measure.count_apply_finset admitted
    rw [pairCount, fiberCount, Measure.count_singleton, admittedCount]
    have invProduct :
        ((reached.card : ℝ≥0∞) * (admitted.card : ℝ≥0∞))⁻¹ =
          (reached.card : ℝ≥0∞)⁻¹ *
            (admitted.card : ℝ≥0∞)⁻¹ := by
      exact ENNReal.mul_inv (Or.inr (by simp)) (Or.inl (by simp))
    rw [invProduct]
    simp only [mul_one]
    have nonzero : (reached.card : ℝ≥0∞) ≠ 0 := by
      exact_mod_cast (Nat.ne_of_gt reachedPositive)
    have finite : (reached.card : ℝ≥0∞) ≠ ⊤ := by simp
    calc
      ((reached.card : ℝ≥0∞)⁻¹ *
          (admitted.card : ℝ≥0∞)⁻¹) *
          (reached.card : ℝ≥0∞) =
        ((reached.card : ℝ≥0∞) * (reached.card : ℝ≥0∞)⁻¹) *
          (admitted.card : ℝ≥0∞)⁻¹ := by ac_rfl
      _ = (admitted.card : ℝ≥0∞)⁻¹ := by
        rw [ENNReal.mul_inv_cancel nonzero finite, one_mul]
  · have intersectionEq :
        (fiber : Set (Past × Next)) ∩
          (Prod.snd ⁻¹' ({value} : Set Next)) = ∅ := by
      ext ⟨prior, current⟩
      simp only [Set.mem_inter_iff, Set.mem_preimage, Set.mem_singleton_iff,
        Finset.mem_coe, Set.mem_empty_iff_false, iff_false]
      dsimp only [fiber]
      rintro ⟨inFiber, currentEq⟩
      have currentMem := (Finset.mem_product.mp inFiber).2
      exact admittedValue (currentEq ▸ currentMem)
    have admittedIntersection : (admitted : Set Next) ∩ {value} = ∅ := by
      ext current
      simp [admittedValue]
    rw [uniformOn, cond_apply fiberMeasurable, intersectionEq]
    rw [uniformOn, cond_apply (Finset.measurableSet admitted),
      admittedIntersection]
    simp

end Cryptopals.FiniteAdaptiveNextUniform
