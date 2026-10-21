import GCM64RrefNullspace

/-! A compact rank certificate for the source binary solver. Each displayed
pivot row carries a Boolean mask of original rows whose XOR produces it. An
identity minor on those displayed rows gives a rank lower bound; independently
checked kernel vectors give the matching upper bound. -/
namespace Cryptopals.GCM64RowProvenanceCertificate

open Cryptopals.GCM64RrefNullspace

set_option maxRecDepth 10000

def combinedRows {rows rank columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2)
    (coefficients : Fin rank → Fin rows → ZMod 2) :
    Fin rank → Fin columns → ZMod 2 :=
  fun index column => ∑ row : Fin rows,
    coefficients index row * source row column

theorem dot_combinedRows {rows rank columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2)
    (coefficients : Fin rank → Fin rows → ZMod 2)
    (index : Fin rank) (vector : Fin columns → ZMod 2) :
    dot (combinedRows source coefficients index) vector =
      ∑ row : Fin rows, coefficients index row * dot (source row) vector := by
  unfold dot combinedRows
  simp_rw [Finset.sum_mul]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro row _
  simp_rw [mul_assoc]
  rw [← Finset.mul_sum]

theorem original_kernel_subset_combined_kernel {rows rank columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2)
    (coefficients : Fin rank → Fin rows → ZMod 2) :
    LinearMap.ker (rowMap source) ≤
      LinearMap.ker (rowMap (combinedRows source coefficients)) := by
  intro vector inKernel
  apply (rowMap_zero_iff _ _).mpr
  intro index
  rw [dot_combinedRows]
  have zero := (rowMap_zero_iff source vector).mp inKernel
  simp [zero]

/-- The solver's pivot-row provenance and identity minor, plus its free
vectors' checked kernel membership and independence, certify the full
original nullspace without a separate rank-elimination algorithm. -/
theorem provenance_and_onehot_kernel_basis {rows rank freeCount columns : Nat}
    (source : Fin rows → Fin columns → ZMod 2)
    (coefficients : Fin rank → Fin rows → ZMod 2)
    (pivotColumns : Fin rank → Fin columns)
    (pivotIdentity : ∀ i j : Fin rank,
      combinedRows source coefficients i (pivotColumns j) =
        if i = j then 1 else 0)
    (vectors : Fin freeCount → Fin columns → ZMod 2)
    (annihilates : ∀ index, rowMap source (vectors index) = 0)
    (independent : LinearIndependent (ZMod 2) vectors)
    (count : rank + freeCount = columns) :
    Submodule.span (ZMod 2) (Set.range vectors) =
      LinearMap.ker (rowMap source) := by
  let derived := combinedRows source coefficients
  have lowerKernel : LinearMap.ker (rowMap source) ≤
      LinearMap.ker (rowMap derived) :=
    original_kernel_subset_combined_kernel source coefficients
  have derivedOnto : Function.Surjective (rowMap derived) :=
    rowMap_surjective derived pivotColumns pivotIdentity
  have derivedRank : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap derived)) = rank := by
    rw [LinearMap.range_eq_top.mpr derivedOnto, finrank_top,
      Module.finrank_fin_fun]
  have kernelLe := Submodule.finrank_mono lowerKernel
  have sourceDimensions := (rowMap source).finrank_range_add_finrank_ker
  have derivedDimensions := (rowMap derived).finrank_range_add_finrank_ker
  rw [Module.finrank_fin_fun] at sourceDimensions
  rw [derivedRank, Module.finrank_fin_fun] at derivedDimensions
  have lowerRank : rank ≤ Module.finrank (ZMod 2)
      (LinearMap.range (rowMap source)) := by omega
  have spanSubset : Submodule.span (ZMod 2) (Set.range vectors) ≤
      LinearMap.ker (rowMap source) := by
    apply Submodule.span_le.mpr
    rintro vector ⟨index, rfl⟩
    exact annihilates index
  have spanDimension : Module.finrank (ZMod 2)
      (Submodule.span (ZMod 2) (Set.range vectors)) = freeCount := by
    simpa using finrank_span_eq_card independent
  have kernelAtLeast : freeCount ≤ Module.finrank (ZMod 2)
      (LinearMap.ker (rowMap source)) := by
    rw [← spanDimension]
    exact Submodule.finrank_mono spanSubset
  have exactDimension : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap source)) + freeCount = columns := by omega
  exact certified_vectors_span_kernel source vectors annihilates
    independent exactDimension

end Cryptopals.GCM64RowProvenanceCertificate
