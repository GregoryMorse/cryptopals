import BiasedLllGapExtraction62
import LllFiniteDirectionGap62

set_option autoImplicit false
set_option Elab.async false

/-! Finite-check interface for the actual source lattice and readout.
The input-specific finite check is stated, not silently assumed to have passed. -/
namespace Cryptopals.BiasedFiniteBoxExtraction62

open BiasedFlatEmbedding62 (rowBasis flattenLinear)
open LllReductionState62 (rationalize)

theorem finite_box_check_recovers_scalar {n radius : Nat} (scale q d : Int)
    (m t u bias : Fin n → Int)
    (equations : ∀ i, d * t i = u i + bias i + m i * q)
    (nonzeroScale : scale ≠ 0) (positiveModulus : 0 < q)
    (lower : 0 ≤ d) (upper : d < q) (positiveRadius : 0 < radius) :
    let source := rowBasis scale q t u
    let independent := BiasedLllIndependence62.row_basis_independent
      scale q t u nonzeroScale (ne_of_gt positiveModulus)
    let result := LllCompleteReduction62.reduceIndependent source independent
    let signed := flattenLinear (fun i => -(bias i * scale), -d, q)
    LllQualityNorms62.alpha ^ (n + 2 - 1) *
      LllGramSchmidtUpdates62.norm (rationalize signed) <
      (radius : Rat) ^ 2 →
    (∀ competitor ∈ LllFiniteDirectionGap62.coordinateBox (n + 2) radius,
      competitor ∈ IntegerLatticeRowOperations.lattice result.state.basis →
      (¬∃ multiple : Int, competitor = multiple • signed) →
      LllQualityNorms62.alpha ^ (n + 2 - 1) *
        LllGramSchmidtUpdates62.norm (rationalize signed) <
        LllGramSchmidtUpdates62.norm (rationalize competitor)) →
    LllPlanarReadout62.readout q
      (result.state.basis (⟨0, by omega⟩ : Fin (n + 2)) (Fin.natAdd n (0 : Fin 2)))
      (result.state.basis (⟨0, by omega⟩ : Fin (n + 2)) (Fin.natAdd n (1 : Fin 2))) = d := by
  dsimp only
  intro threshold checked
  let source := rowBasis scale q t u
  let independent := BiasedLllIndependence62.row_basis_independent
    scale q t u nonzeroScale (ne_of_gt positiveModulus)
  let result := LllCompleteReduction62.reduceIndependent source independent
  let signed := flattenLinear (fun i => -(bias i * scale), -d, q)
  have gap := LllFiniteDirectionGap62.direction_gap_of_finite_box
    result.state.basis signed positiveRadius threshold checked
  exact BiasedLllGapExtraction62.direction_gap_recovers_canonical_scalar
    scale q d m t u bias equations nonzeroScale positiveModulus lower upper gap

end Cryptopals.BiasedFiniteBoxExtraction62
