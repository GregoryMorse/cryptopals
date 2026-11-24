import BiasedLllIndependence62
import LllFiniteRowScan62

set_option autoImplicit false
set_option Elab.async false

/-! Row-scan completeness for the initialized LLL output, conditional only
on exposure of the designated signed vector in some output row. -/
namespace Cryptopals.BiasedLllRowScan62

open BiasedFlatEmbedding62 (rowBasis flattenLinear)

private theorem signed_candidate {n : Nat} (scale q d : Int)
    (bias : Fin n → Int) (positive : 0 < q)
    (lower : 0 ≤ d) (upper : d < q) :
    LllFiniteRowScan62.rowCandidate q
      (flattenLinear (fun i => -(bias i * scale), -d, q)) = some d := by
  apply LllFiniteRowScan62.positive_signed_row_candidate q d _ positive lower upper
  · simp [BiasedFlatEmbedding62.flattenLinear, BiasedFlatEmbedding62.flattenHom,
      BiasedFlatEmbedding62.flatten]
  · simp [BiasedFlatEmbedding62.flattenLinear, BiasedFlatEmbedding62.flattenHom,
      BiasedFlatEmbedding62.flatten]

private theorem opposite_candidate {n : Nat} (scale q d : Int)
    (bias : Fin n → Int) (positive : 0 < q)
    (lower : 0 ≤ d) (upper : d < q) :
    LllFiniteRowScan62.rowCandidate q
      (-flattenLinear (fun i => -(bias i * scale), -d, q)) = some d := by
  apply LllFiniteRowScan62.negative_signed_row_candidate q d _ positive lower upper
  · simp [BiasedFlatEmbedding62.flattenLinear, BiasedFlatEmbedding62.flattenHom,
      BiasedFlatEmbedding62.flatten]
  · simp [BiasedFlatEmbedding62.flattenLinear, BiasedFlatEmbedding62.flattenHom,
      BiasedFlatEmbedding62.flatten]

theorem computed_row_scan_recovers {n : Nat} (scale q d : Int)
    (t u bias : Fin n → Int)
    (nonzeroScale : scale ≠ 0) (positiveModulus : 0 < q)
    (lower : 0 ≤ d) (upper : d < q)
    (publicCheck : Int → Bool)
    (accepted : publicCheck d = true)
    (unique : ∀ candidate, publicCheck candidate = true → candidate = d) :
    let source := rowBasis scale q t u
    let independent := BiasedLllIndependence62.row_basis_independent
      scale q t u nonzeroScale (ne_of_gt positiveModulus)
    let result := LllCompleteReduction62.reduceIndependent source independent
    let signed := flattenLinear (fun i => -(bias i * scale), -d, q)
    (∃ row, result.state.basis row = signed ∨
      result.state.basis row = -signed) →
    LllFiniteRowScan62.firstVerified q result.state.basis publicCheck = some d := by
  dsimp only
  intro exposure
  let source := rowBasis scale q t u
  let independent := BiasedLllIndependence62.row_basis_independent
    scale q t u nonzeroScale (ne_of_gt positiveModulus)
  let result := LllCompleteReduction62.reduceIndependent source independent
  rcases exposure with ⟨row, same | opposite⟩
  · have candidateAt : LllFiniteRowScan62.rowCandidate q (result.state.basis row) =
        some d := by
      rw [same]
      exact signed_candidate scale q d bias positiveModulus lower upper
    exact LllFiniteRowScan62.first_verified_eq_some_of_row q d result.state.basis
      publicCheck row candidateAt accepted unique
  · have candidateAt : LllFiniteRowScan62.rowCandidate q (result.state.basis row) =
        some d := by
      rw [opposite]
      exact opposite_candidate scale q d bias positiveModulus lower upper
    exact LllFiniteRowScan62.first_verified_eq_some_of_row q d result.state.basis
      publicCheck row candidateAt accepted unique

end Cryptopals.BiasedLllRowScan62
