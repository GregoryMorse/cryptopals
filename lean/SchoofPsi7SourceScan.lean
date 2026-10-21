import SchoofPsi7JacobianSource

/-! Exact source-level seventh-torsion trace scan. The quotient arithmetic
    comes from the manual Python operations and each intermediate has an
    independent Lean kernel check. Rootwise geometric transport remains
    a separate obligation. -/
namespace Cryptopals.SchoofPsi7SourceScan

open Cryptopals.SchoofPsi7JacobianSource
open Cryptopals.SchoofPsi7ScanData

def target : SourcePoint := sourceAddDistinct second origin
def candidate : SourcePoint := sourceDouble curveA (sourceDouble curveA first)

theorem target_matches_data : target = ⟨targetX, targetY, targetZ⟩ := by
  exact source_add_matches_data

theorem candidate_matches_data :
    candidate = ⟨candidateX, candidateY, candidateZ⟩ := by
  rw [candidate, first_double_matches_data]
  simpa only [doubled] using second_double_matches_data

theorem exact_source_scan :
    pairMul target.x (pairMul candidate.z candidate.z) =
      pairMul candidate.x (pairMul target.z target.z) ∧
    pairMul target.y (pairMul candidate.z
      (pairMul candidate.z candidate.z)) =
      pairMul candidate.y (pairMul target.z
        (pairMul target.z target.z)) := by
  unfold target candidate
  have secondDouble :
      sourceDouble curveA ⟨doubleX, doubleY, doubleZ⟩ =
        ⟨candidateX, candidateY, candidateZ⟩ := by
    simpa only [doubled] using second_double_matches_data
  rw [source_add_matches_data, first_double_matches_data, secondDouble]
  change pairMul targetX (pairMul candidateZ candidateZ) =
      pairMul candidateX (pairMul targetZ targetZ) ∧
    pairMul targetY (pairMul candidateZ
      (pairMul candidateZ candidateZ)) =
      pairMul candidateY (pairMul targetZ
        (pairMul targetZ targetZ))
  have cz : pairMul candidateZ candidateZ = candidateZSquared :=
    Cryptopals.SchoofPsi7ScanCross.candidate_z_squared
  have tz : pairMul targetZ targetZ = targetZSquared :=
    Cryptopals.SchoofPsi7ScanCross.target_z_squared
  have cz3 : pairMul candidateZ candidateZSquared = candidateZCubed :=
    Cryptopals.SchoofPsi7ScanCross.candidate_z_cubed
  have tz3 : pairMul targetZ targetZSquared = targetZCubed :=
    Cryptopals.SchoofPsi7ScanCross.target_z_cubed
  have xl : pairMul targetX candidateZSquared = xLeft :=
    Cryptopals.SchoofPsi7ScanCross.x_left_product
  have xr : pairMul candidateX targetZSquared = xRight :=
    Cryptopals.SchoofPsi7ScanCross.x_right_product
  have yl : pairMul targetY candidateZCubed = yLeft :=
    Cryptopals.SchoofPsi7ScanCross.y_left_product
  have yr : pairMul candidateY targetZCubed = yRight :=
    Cryptopals.SchoofPsi7ScanCross.y_right_product
  rw [cz, tz, cz3, tz3, xl, xr, yl, yr]
  exact Cryptopals.SchoofPsi7ScanCross.projective_cross_products

end Cryptopals.SchoofPsi7SourceScan
