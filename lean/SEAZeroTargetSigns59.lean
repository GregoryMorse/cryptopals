import SEAManualSquareRoot59
import SEAEtaRootSelection59

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! Complete B-sign enumeration for the zero-j-partial target. The manual
root algorithm and both signs cover the true normalized sixth weight;
neither a preferred square-root sign nor a rational square scale is used.
Finite-field identification of that true target remains a separate gate. -/
namespace Cryptopals.SEAZeroTargetSigns59

open SEAManualSquareRoot59

def targetSigns {F : Type*} [Field F] [DecidableEq F] (ell : Nat) (root : F) : List F :=
  [2*(ell:F)^6*root,-(2*(ell:F)^6*root)].eraseDups

theorem target_signs_mem_iff {F : Type*} [Field F] [DecidableEq F] (ell : Nat) (root target : F) :
    target∈targetSigns ell root ↔ target=2*(ell:F)^6*root ∨ target = -(2*(ell:F)^6*root) := by
  simp only [targetSigns,List.mem_eraseDups,List.mem_cons,List.not_mem_nil,or_false]

theorem target_signs_bound {F : Type*} [Field F] [DecidableEq F] (ell : Nat) (root : F) :
    (targetSigns ell root).length ≤ 2 := by
  by_cases same : 2*(ell:F)^6*root = -(2*(ell:F)^6*root)
  · simp [targetSigns,List.eraseDups_cons,← same]
  · simp [targetSigns,List.eraseDups_cons,Ne.symm same]

theorem target_signs_zero {F : Type*} [Field F] [DecidableEq F] (ell : Nat) :
    targetSigns ell (0:F)=[0] := by
  simp [targetSigns,List.eraseDups_cons]

theorem target_radicand {F : Type*} [Field F] (fourth sixth delta : F) (deltaNZ : delta≠0)
    (discriminant : fourth^3-sixth^2=1728*delta) :
    (fourth^3/delta-1728)*delta=sixth^2 := by
  field_simp [deltaNZ]
  linear_combination discriminant

theorem target_signs_cover_sixth {F : Type*} [Field F] [DecidableEq F]
    (ell : Nat) (sixth root : F) (sameSquare : root^2=sixth^2) :
    -2*(ell:F)^6*sixth ∈ targetSigns ell root := by
  rw [target_signs_mem_iff]
  obtain same | opposite := sq_eq_sq_iff_eq_or_eq_neg.mp sameSquare
  · right
    rw [same]
    ring
  · left
    rw [opposite]
    ring

theorem manual_zero_target_complete (p ell budget : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (fourth sixth delta : ZMod p) (deltaNZ : delta≠0)
    (discriminant : fourth^3-sixth^2=1728*delta)
    (available : p%4≠3 → ∃ candidate, SEATonelliParameters59.nonresidueScan p budget 2=some candidate) :
    ∃ root, manualRoot p budget ((fourth^3/delta-1728)*delta)=.ok (some root) ∧
      root < p ∧ -2*(ell:ZMod p)^6*sixth ∈ targetSigns ell (root:ZMod p) := by
  have squareLaw := target_radicand fourth sixth delta deltaNZ discriminant
  have square : IsSquare ((fourth^3/delta-1728)*delta) := by
    rw [squareLaw]
    exact ⟨sixth,by ring⟩
  obtain ⟨root,returned,verified,bounded⟩ := manual_square_completes p large budget _ square available
  refine ⟨root,returned,bounded,target_signs_cover_sixth ell sixth (root:ZMod p) ?_⟩
  exact verified.trans squareLaw

end Cryptopals.SEAZeroTargetSigns59
