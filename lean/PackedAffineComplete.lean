import PackedAffineSolver
import PackedAffineKernel

set_option autoImplicit false

/-! Complete mathematical solver contract, including every bounded packed
integer solution and the actual extracted binary-XOR basis. -/
namespace Cryptopals.PackedAffineComplete

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCMLengthExtension
open Cryptopals.PackedMatrixSemantics
open Cryptopals.PackedAffineController
open Cryptopals.PackedAffineSolver

theorem binary_representation (value : ZMod 2) : (if value = 1 then 1 else 0) = value := by
  have all : ∀ value : ZMod 2, (if value = 1 then 1 else 0) = value := by decide
  exact all value

def packVector {columns : Nat} (vector : Fin columns → ZMod 2) : Nat :=
  packBooleanRow (fun column => decide (vector column = 1))

theorem pack_vector_bounded {columns : Nat} (vector : Fin columns → ZMod 2) : packVector vector < 2 ^ columns :=
  packBooleanRow_lt_two_pow _

theorem unpack_pack_vector {columns : Nat} (vector : Fin columns → ZMod 2) :
    unpackBits columns (packVector vector) = vector := by
  rw [packVector, unpack_pack]
  funext column
  simp only [decide_eq_true_eq]
  exact binary_representation (vector column)

theorem solvable_iff_bounded_integer {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    (∃ vector : Fin columns → ZMod 2,
      rowMap (fun row => unpackBits columns (matrix row)) vector = fun row => (values row : ZMod 2)) ↔
      ∃ value : Nat, value < 2 ^ columns ∧
        rowMap (fun row => unpackBits columns (matrix row)) (unpackBits columns value) =
          fun row => (values row : ZMod 2) := by
  constructor
  · rintro ⟨vector, solves⟩
    exact ⟨packVector vector, pack_vector_bounded vector, by rwa [unpack_pack_vector]⟩
  · rintro ⟨value, _, solves⟩
    exact ⟨unpackBits columns value, solves⟩

theorem returns_some_iff_solvable {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    (∃ value, solve columns matrix values = some value) ↔
      ∃ candidate : Nat, candidate < 2 ^ columns ∧
        rowMap (fun row => unpackBits columns (matrix row)) (unpackBits columns candidate) =
          fun row => (values row : ZMod 2) := by
  rw [← solvable_iff_bounded_integer, ← not_iff_not, ← rejected_iff_no_solution]
  cases solve columns matrix values <;> simp

def basisList {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) : List Nat :=
  List.ofFn (Cryptopals.PackedAffineKernel.basis (result columns matrix values) (result_prefix columns matrix values))

theorem basis_list_bounded {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat)
    (value : Nat) (member : value ∈ basisList columns matrix values) : value < 2 ^ columns := by
  obtain ⟨index, rfl⟩ := List.mem_ofFn.1 member
  exact Cryptopals.PackedAffineKernel.basis_bounded _ _ index

theorem basis_list_span {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    Submodule.span (ZMod 2) (((basisList columns matrix values).map (unpackBits columns)).toFinset :
      Set (Fin columns → ZMod 2)) =
      LinearMap.ker (rowMap (fun row => unpackBits columns (matrix row))) := by
  have rangeEq : (((basisList columns matrix values).map (unpackBits columns)).toFinset :
      Set (Fin columns → ZMod 2)) = Set.range (fun free => unpackBits columns
        (Cryptopals.PackedAffineKernel.basis (result columns matrix values)
          (result_prefix columns matrix values) free)) := by
    ext vector
    simp only [basisList, List.map_ofFn, Function.comp_apply, Finset.mem_coe, List.mem_toFinset,
      List.mem_ofFn, Set.mem_range]
  rw [rangeEq]
  exact Cryptopals.PackedAffineKernel.generated_original_kernel columns matrix values

theorem xor_is_difference (columns left right : Nat) :
    unpackBits columns (left ^^^ right) = unpackBits columns left - unpackBits columns right := by
  funext bit
  simp only [unpackBits, Nat.testBit_xor, Pi.sub_apply]
  cases left.testBit bit.val <;> cases right.testBit bit.val <;> decide

theorem all_packed_solutions {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat)
    (particular : Nat) (accepted : solve columns matrix values = some particular)
    (candidate : Nat) (bounded : candidate < 2 ^ columns) :
    (rowMap (fun row => unpackBits columns (matrix row)) (unpackBits columns candidate) =
      fun row => (values row : ZMod 2)) ↔
        candidate ^^^ particular ∈ packedSpan (basisList columns matrix values) := by
  rw [packedSpan_mem_iff_linear_span columns _ (basis_list_bounded columns matrix values) _
    (Nat.xor_lt_two_pow bounded (accepted_bounded columns matrix values particular accepted)),
    basis_list_span, xor_is_difference]
  exact accepted_solution_set columns matrix values particular accepted (unpackBits columns candidate)

theorem basis_list_count {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat) :
    (result columns matrix values).rank + (basisList columns matrix values).length = columns := by
  rw [basisList, List.length_ofFn]
  exact Cryptopals.PackedAffineKernel.rank_nullity _ _

theorem accepted_unique_of_unique_system {rows : Nat} (columns : Nat) (matrix values : Fin rows → Nat)
    (unique : ∃! candidate : Fin (2 ^ columns),
      rowMap (fun row => unpackBits columns (matrix row)) (unpackBits columns candidate.val) =
        fun row => (values row : ZMod 2)) :
    ∃ value, solve columns matrix values = some value ∧ value < 2 ^ columns ∧
      ∀ candidate : Fin (2 ^ columns),
        (rowMap (fun row => unpackBits columns (matrix row)) (unpackBits columns candidate.val) =
          fun row => (values row : ZMod 2)) → candidate.val = value := by
  obtain ⟨witness, witnessSolves, uniqueness⟩ := unique
  obtain ⟨value, accepted⟩ := (returns_some_iff_solvable columns matrix values).2
    ⟨witness.val, witness.isLt, witnessSolves⟩
  have bounded := accepted_bounded columns matrix values value accepted
  have resultUnique := uniqueness ⟨value, bounded⟩ (accepted_solves columns matrix values value accepted)
  refine ⟨value, accepted, bounded, ?_⟩
  intro candidate candidateSolves
  have same := (uniqueness candidate candidateSolves).trans resultUnique.symm
  exact congrArg Fin.val same

end Cryptopals.PackedAffineComplete
