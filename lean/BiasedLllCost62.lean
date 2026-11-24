import BiasedFlatEmbedding62
import LllPolynomialWork62

set_option autoImplicit false
set_option Elab.async false

/-! The actual initialized integer LLL reducer applied to the explicit
signed-source rows. Independence and entry height are exposed as premises;
they are not inferred from a successful example or from a returned row. -/
namespace Cryptopals.BiasedLllCost62

open BiasedFlatEmbedding62 (rowBasis flattenLinear)

theorem reduced_member_and_polynomial_work {n : Nat} (scale q d : Int)
    (m t u bias : Fin n → Int)
    (equations : ∀ i, d * t i = u i + bias i + m i * q)
    (independent : LinearIndependent Rat
      (fun row : Fin (n + 2) =>
        LllReductionState62.rationalize (rowBasis scale q t u row)))
    (height : Nat)
    (entries : ∀ row column, |rowBasis scale q t u row column| ≤ (2 : Int) ^ height) :
    let source := rowBasis scale q t u
    let result := LllCompleteReduction62.reduceIndependent source independent
    LllReducedPrefix62.IsReduced result.state ∧
      flattenLinear (fun i => -(bias i * scale), -d, q) ∈
        IntegerLatticeRowOperations.lattice result.state.basis ∧
      LllPolynomialWork62.cost source independent height ≤
        LllPolynomialWork62.polynomialBound
          (LllPolynomialWork62.inputSize (n + 2) (n + 2) height) := by
  dsimp only
  refine ⟨LllCompleteReduction62.reduction_returns_reduced _ independent, ?_,
    LllPolynomialWork62.polynomial_cost_bound _ independent height entries⟩
  rw [LllCompleteReduction62.reduction_preserves_lattice _ independent]
  exact BiasedFlatEmbedding62.flattened_signed_mem scale q d m t u bias equations

end Cryptopals.BiasedLllCost62
