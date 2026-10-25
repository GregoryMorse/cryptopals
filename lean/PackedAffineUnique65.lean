import PackedAffineComplete
import GCM65PackedFullRank
import GCM65ByteEncoding

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Instantiate the computed affine solver at the complete 17-by-128
system. The existing full-rank theorem proves existence and uniqueness;
no successful solver output is an input to this route. -/
namespace Cryptopals.PackedAffineUnique65

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCMLengthExtension
open Cryptopals.GCM64PackedDependency
open Cryptopals.GCM64PackedEdit
open Cryptopals.GCM64CandidateEffect
open Cryptopals.GCM64SmallCandidateRank
open Cryptopals.PackedMatrixSemantics
open Cryptopals.PackedAffineSolver
open Cryptopals.PackedAffineComplete

def equation (output : Fin 17) (input : Fin 128) : Nat :=
  candidateEquation (liftSeventeenRow output) (inputBitWord input).toNat

def matrix : Fin 2176 → Nat := flatRow equation

def values (target : Fin 17 → Fin 128 → ZMod 2) : Fin 2176 → Nat :=
  flatRow (fun output input => (target output input).val)

theorem matrix_order : rowMajor equation = List.ofFn matrix := row_major_eq_ofFn equation

theorem matrix_count : (rowMajor equation).length = 2176 := row_major_length equation

theorem equations_iff (target : Fin 17 → Fin 128 → ZMod 2) (value : Nat) :
    (rowMap (fun row => unpackBits 2176 (matrix row)) (unpackBits 2176 value) =
      fun row => (values target row : ZMod 2)) ↔
      ∀ output : Fin 17, ∀ input : Fin 128,
        ((manualPackedDot 2176 (equation output input) value : Nat) : ZMod 2) = target output input := by
  constructor
  · intro solves output input
    have atRow := congrFun solves (finProdFinEquiv (output, input))
    change dot (unpackBits 2176 (matrix (finProdFinEquiv (output, input))))
      (unpackBits 2176 value) = (values target (finProdFinEquiv (output, input)) : ZMod 2) at atRow
    rw [matrix, values, flat_row_nested, flat_row_nested, ZMod.natCast_zmod_val] at atRow
    exact (manual_dot_linear 2176 _ _).trans atRow
  · intro solves
    funext row
    change dot (unpackBits 2176 (matrix row)) (unpackBits 2176 value) = (values target row : ZMod 2)
    rw [matrix, values, flat_row_numeric, flat_row_numeric, ZMod.natCast_zmod_val, ← manual_dot_linear]
    exact solves (Fin.divNat (m := 17) (n := 128) row) (Fin.modNat (m := 17) (n := 128) row)

theorem unique_bounded_system (target : Fin 17 → Fin 128 → ZMod 2) :
    ∃! candidate : Fin (2 ^ 2176),
      rowMap (fun row => unpackBits 2176 (matrix row)) (unpackBits 2176 candidate.val) =
        fun row => (values target row : ZMod 2) := by
  obtain ⟨candidate, solves, unique⟩ := packed_affine_integer_unique target
  refine ⟨candidate, (equations_iff target candidate.val).2 solves, ?_⟩
  intro other otherSolves
  exact unique other ((equations_iff target other.val).1 otherSolves)

theorem computed_unique (target : Fin 17 → Fin 128 → ZMod 2) :
    ∃ value, solve 2176 matrix (values target) = some value ∧ value < 2 ^ 2176 ∧
      ∀ candidate : Fin (2 ^ 2176),
        (∀ output : Fin 17, ∀ input : Fin 128,
          ((manualPackedDot 2176 (equation output input) candidate.val : Nat) : ZMod 2) = target output input) →
            candidate.val = value := by
  obtain ⟨value, accepted, bounded, unique⟩ :=
    accepted_unique_of_unique_system 2176 matrix (values target) (unique_bounded_system target)
  exact ⟨value, accepted, bounded, fun candidate solves => unique candidate ((equations_iff target _).2 solves)⟩

theorem never_rejects (target : Fin 17 → Fin 128 → ZMod 2) :
    solve 2176 matrix (values target) ≠ none := by
  obtain ⟨value, accepted, _, _⟩ := computed_unique target
  rw [accepted]
  exact Option.some_ne_none value

def decode (value : Nat) : Fin 17 → GF128Bit.Word := editsOfList (selectedBitsFromTweak value)

theorem decoded_exact_integer (value : Nat) (bounded : value < 2 ^ 2176) : packEdits (decode value) = value := by
  obtain ⟨edits, same⟩ := packedFin_bijective.2 ⟨value, bounded⟩
  have packed : packEdits edits = value := congrArg Fin.val same
  rw [← packed, decode, unpack_pack_edits]

theorem accepted_edits (target : Fin 17 → Fin 128 → ZMod 2) (value : Nat)
    (accepted : solve 2176 matrix (values target) = some value) : packedRowMap (decode value) = target := by
  have equations := (equations_iff target value).1 (accepted_solves 2176 matrix (values target) value accepted)
  funext output input
  change ((manualPackedDot 2176 (equation output input) (packEdits (decode value)) : Nat) : ZMod 2) = _
  rw [decoded_exact_integer value (accepted_bounded 2176 matrix (values target) value accepted)]
  exact equations output input

theorem computed_edits_unique (target : Fin 17 → Fin 128 → ZMod 2) :
    ∃ value, solve 2176 matrix (values target) = some value ∧ packEdits (decode value) = value ∧
      packedRowMap (decode value) = target ∧
      ∀ edits : Fin 17 → GF128Bit.Word, packedRowMap edits = target → edits = decode value := by
  obtain ⟨value, accepted, bounded, _⟩ := computed_unique target
  have matching := accepted_edits target value accepted
  exact ⟨value, accepted, decoded_exact_integer value bounded, matching,
    fun edits solves => packedRowMap_bijective.1 (solves.trans matching.symm)⟩

end Cryptopals.PackedAffineUnique65
