import BiasedLllIndependence62
import LllPrimitiveExposure62
import LllPlanarReadout62

set_option autoImplicit false
set_option Elab.async false

/-! A precise conditional extraction boundary for the computed LLL basis.
The direction gap is an explicit premise; reducedness alone does not supply it. -/
namespace Cryptopals.BiasedLllGapExtraction62

open BiasedFlatEmbedding62 (rowBasis flattenLinear)

private def firstRow (n : Nat) : Fin (n + 2) := ⟨0, by omega⟩

private theorem signed_nonzero {n : Nat} (scale q d : Int) (bias : Fin n → Int)
    (nonzeroModulus : q ≠ 0) :
    flattenLinear (fun i => -(bias i * scale), -d, q) ≠ 0 := by
  intro vanishes
  have last := congrArg (fun vector : Fin (n + 2) → Int =>
    vector (Fin.natAdd n (1 : Fin 2))) vanishes
  simp [BiasedFlatEmbedding62.flattenLinear, BiasedFlatEmbedding62.flattenHom,
    BiasedFlatEmbedding62.flatten] at last
  exact nonzeroModulus last

theorem gap_exposes_computed_first_row {n : Nat} (scale q d : Int)
    (m t u bias : Fin n → Int)
    (equations : ∀ i, d * t i = u i + bias i + m i * q)
    (nonzeroScale : scale ≠ 0) (nonzeroModulus : q ≠ 0) :
    let source := rowBasis scale q t u
    let independent := BiasedLllIndependence62.row_basis_independent
      scale q t u nonzeroScale nonzeroModulus
    let result := LllCompleteReduction62.reduceIndependent source independent
    let signed := flattenLinear (fun i => -(bias i * scale), -d, q)
    LllPrimitiveExposure62.DirectionGap result.state.basis signed →
      result.state.basis (firstRow n) = signed ∨
        result.state.basis (firstRow n) = -signed := by
  dsimp only
  intro gap
  let source := rowBasis scale q t u
  let independent := BiasedLllIndependence62.row_basis_independent
    scale q t u nonzeroScale nonzeroModulus
  let result := LllCompleteReduction62.reduceIndependent source independent
  let signed := flattenLinear (fun i => -(bias i * scale), -d, q)
  have valid : LllReductionState62.Valid result.state :=
    (LllCompleteReduction62.reduction_correct source independent).1
  have reduced : LllReducedPrefix62.IsReduced result.state :=
    (LllCompleteReduction62.reduction_correct source independent).2.1
  have member : signed ∈ IntegerLatticeRowOperations.lattice result.state.basis := by
    rw [LllCompleteReduction62.reduction_preserves_lattice source independent]
    exact BiasedFlatEmbedding62.flattened_signed_mem scale q d m t u bias equations
  have nonzero : signed ≠ 0 := signed_nonzero scale q d bias nonzeroModulus
  exact LllPrimitiveExposure62.direction_gap_exposes result.state valid reduced
    (firstRow n) rfl signed member nonzero gap

private theorem signed_middle {n : Nat} (scale q d : Int) (bias : Fin n → Int) :
    flattenLinear (fun i => -(bias i * scale), -d, q)
      (Fin.natAdd n (0 : Fin 2)) = -d := by
  simp [BiasedFlatEmbedding62.flattenLinear, BiasedFlatEmbedding62.flattenHom,
    BiasedFlatEmbedding62.flatten]

private theorem signed_last {n : Nat} (scale q d : Int) (bias : Fin n → Int) :
    flattenLinear (fun i => -(bias i * scale), -d, q)
      (Fin.natAdd n (1 : Fin 2)) = q := by
  simp [BiasedFlatEmbedding62.flattenLinear, BiasedFlatEmbedding62.flattenHom,
    BiasedFlatEmbedding62.flatten]

theorem direction_gap_recovers_canonical_scalar {n : Nat} (scale q d : Int)
    (m t u bias : Fin n → Int)
    (equations : ∀ i, d * t i = u i + bias i + m i * q)
    (nonzeroScale : scale ≠ 0) (positiveModulus : 0 < q)
    (lower : 0 ≤ d) (upper : d < q) :
    let source := rowBasis scale q t u
    let independent := BiasedLllIndependence62.row_basis_independent
      scale q t u nonzeroScale (ne_of_gt positiveModulus)
    let result := LllCompleteReduction62.reduceIndependent source independent
    let signed := flattenLinear (fun i => -(bias i * scale), -d, q)
    LllPrimitiveExposure62.DirectionGap result.state.basis signed →
      LllPlanarReadout62.readout q
        (result.state.basis (firstRow n) (Fin.natAdd n (0 : Fin 2)))
        (result.state.basis (firstRow n) (Fin.natAdd n (1 : Fin 2))) = d := by
  dsimp only
  intro gap
  have exposed := gap_exposes_computed_first_row scale q d m t u bias
    equations nonzeroScale (ne_of_gt positiveModulus) gap
  rcases exposed with same | opposite
  · rw [same, signed_middle, signed_last]
    simpa [LllPlanarReadout62.horizontal, LllPlanarReadout62.vertical,
      Int.emod_eq_of_lt lower upper] using
      (LllPlanarReadout62.positive_readout q d 0 positiveModulus)
  · rw [opposite]
    simp only [Pi.neg_apply, signed_middle, signed_last, neg_neg]
    simpa [LllPlanarReadout62.horizontal, LllPlanarReadout62.vertical,
      Int.emod_eq_of_lt lower upper] using
      (LllPlanarReadout62.negative_readout q d 0 positiveModulus)

end Cryptopals.BiasedLllGapExtraction62
