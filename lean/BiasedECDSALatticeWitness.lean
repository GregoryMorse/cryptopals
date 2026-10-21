import Mathlib.Tactic.Ring
import Mathlib.Tactic.LinearCombination
import Mathlib.Algebra.Field.ZMod
import Mathlib.Tactic.FieldSimp

set_option autoImplicit false

/-! The exact Challenge 62 lattice witness, before reduction. Each of the
twenty q-scaled diagonal rows has coefficient `mᵢ`, the t-row has
coefficient `-d`, and the u-row has coefficient one. -/
namespace Cryptopals.BiasedECDSALatticeWitness

/-- The actual signing congruence, after dividing by `s·2^l`, supplies
the hidden-number relation used to construct the lattice rows. -/
theorem biased_nonce_hidden_equation {q : Nat} [Fact (Nat.Prime q)]
    (s r hash secret scale bias : ZMod q)
    (denominatorNonzero : s * scale ≠ 0)
    (signatureEquation : s * (scale * bias) = hash + secret * r) :
    secret * (r * (s * scale)⁻¹) =
      hash * (-(s * scale))⁻¹ + bias := by
  have sNonzero : s ≠ 0 := by
    intro zero
    exact denominatorNonzero (by simp [zero])
  have scaleNonzero : scale ≠ 0 := by
    intro zero
    exact denominatorNonzero (by simp [zero])
  rw [inv_neg]
  field_simp [sNonzero, scaleNonzero]
  linear_combination -signatureEquation

def sourceCombination {n : Nat} (scale q d : Int)
    (m t u : Fin n → Int) : (Fin n → Int) × Int × Int :=
  (fun i => m i * (q * scale) + (-d) * (t i * scale) + u i * scale,
    -d, q)

/-- The source basis contains a short vector whose top coordinates are
the negative biased nonces and whose two sentinels are exactly `-d,q`.
This proves existence of the intended lattice vector, not that LLL must
expose it as one of its returned basis rows. -/
theorem source_combination_is_bias_vector {n : Nat}
    (scale q d : Int) (m t u bias : Fin n → Int)
    (equations : ∀ i, d * t i = u i + bias i + m i * q) :
    sourceCombination scale q d m t u =
      (fun i => -(bias i * scale), -d, q) := by
  apply Prod.ext
  · funext i
    dsimp [sourceCombination]
    linear_combination (-scale) * equations i
  · rfl

end Cryptopals.BiasedECDSALatticeWitness
