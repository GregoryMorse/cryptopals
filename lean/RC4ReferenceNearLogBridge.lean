import RC4FixedReferenceTail

/-! Convert a close ideal log-likelihood score to the square-root ratio
    event controlled by the near-winner moment bound. -/
namespace Cryptopals.RC4ReferenceNearLogBridge

abbrev Byte := Fin 256

theorem log_near_implies_ratio
    (q : Byte → ℝ) (delta : Byte) (threshold : ℝ)
    {n : Nat} (sample : Fin n → Byte)
    (positive : ∀ value, 0 < q value)
    (near : Real.log (RC4FixedReferenceTail.referenceScore q sample 0) ≤
      Real.log (RC4FixedReferenceTail.referenceScore q sample delta) +
        2 * threshold) :
    Real.exp (-threshold) ≤
      RC4FixedReferenceTail.referenceRatio q delta sample := by
  have htrue : 0 < RC4FixedReferenceTail.referenceScore q sample 0 := by
    unfold RC4FixedReferenceTail.referenceScore
    exact Finset.prod_pos (fun i _ => positive (sample i ^^^ 0))
  have hrival : 0 < RC4FixedReferenceTail.referenceScore q sample delta := by
    unfold RC4FixedReferenceTail.referenceScore
    exact Finset.prod_pos (fun i _ => positive (sample i ^^^ delta))
  have hlog :
      Real.log (RC4FixedReferenceTail.referenceScore q sample 0) -
          2 * threshold ≤
        Real.log (RC4FixedReferenceTail.referenceScore q sample delta) := by
    linarith
  have hexp := Real.exp_le_exp.mpr hlog
  rw [Real.exp_log hrival] at hexp
  have hfactor :
      Real.exp (Real.log (RC4FixedReferenceTail.referenceScore q sample 0) -
        2 * threshold) =
        (Real.exp (-threshold)) ^ 2 *
          RC4FixedReferenceTail.referenceScore q sample 0 := by
    rw [sub_eq_add_neg, Real.exp_add, Real.exp_log htrue]
    have hp : Real.exp (-(2 * threshold)) =
        (Real.exp (-threshold)) ^ 2 := by
      rw [← Real.exp_nat_mul]
      congr 1
      ring
    rw [hp]
    ring
  rw [hfactor] at hexp
  exact RC4FixedReferenceTail.reference_score_near_true_implies_ratio
    q delta threshold sample positive hexp

end Cryptopals.RC4ReferenceNearLogBridge
