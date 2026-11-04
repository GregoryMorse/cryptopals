import SEAKernelSeriesCompose
import SEACoefficientIndices

set_option autoImplicit false
set_option Elab.async false

/-! All index arithmetic of the source's logarithm/exponential arrays from
the validated odd auxiliary level. Products involving field coefficients
or two denominator factors remain arbitrary precision in both hosts. -/
namespace Cryptopals.SEAKernelSeriesNativeBounds

open SEACoefficientIndices

theorem seed_inside (degree : Nat) (positive : 1 ≤ degree) : 1 < degree+1 := by omega

theorem log_array_access (degree k : Nat) (positive : 1 ≤ k) (within : k < degree) :
    k < degree ∧ k+1 < degree+1 ∧ 1 < degree+1 := by omega

theorem exp_array_access (degree n k : Nat) (row : n ≤ degree) (positive : 1 ≤ k) (within : k ≤ n) :
    k < degree+1 ∧ n-k < n ∧ n-k < degree+1 ∧ n < degree+1 := by omega

theorem log_native_controls (ell limit k : Nat) (large : 3 ≤ ell) (odd : ell%2=1) (fits : ell ≤ limit)
    (within : k < degree ell) :
    degree ell+1 ≤ limit ∧ k+1 ≤ limit ∧ 2*k ≤ limit ∧ 2*k+1 ≤ limit ∧ 2*k+2 ≤ limit := by
  have split := degree_split ell odd
  have positive := degree_positive ell large
  omega

theorem exp_native_controls (ell limit n k : Nat) (large : 3 ≤ ell) (odd : ell%2=1) (fits : ell ≤ limit)
    (row : n ≤ degree ell) (within : k ≤ n) :
    n+1 ≤ limit ∧ k+1 ≤ limit ∧ n-k ≤ limit ∧ degree ell+1 ≤ limit := by
  have split := degree_split ell odd
  have positive := degree_positive ell large
  omega

theorem auxiliary_completion_boundary (logCsharp expCsharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (field : 2<p) (large : 3 ≤ ell) (odd : ell%2=1) (coordinateSum : Int)
    (source target : SEAKernelSeriesPrograms.Cells) :
    (∃ after, (SEAKernelSeriesCompose.compute logCsharp expCsharp p ell (degree ell) coordinateSum source target).value=some after) ↔ ell ≤ p := by
  rw [SEAKernelSeriesCompose.return_iff_characteristic logCsharp expCsharp p ell (degree ell) field coordinateSum source target]
  have split := degree_split ell odd
  have positive := degree_positive ell large
  omega

theorem coefficient_domain_implies_series_domain (ell p : Nat) (large : 3 ≤ ell) (odd : ell%2=1) (bound : ell<p) :
    2*degree ell<p ∧ degree ell<p := by
  have split := degree_split ell odd
  have positive := degree_positive ell large
  omega

end Cryptopals.SEAKernelSeriesNativeBounds
