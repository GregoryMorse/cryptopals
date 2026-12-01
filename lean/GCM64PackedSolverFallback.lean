import PackedAffineBasisFreeMinor
import GCM64SourceWindowCertificate

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Instantiate the source fallback certificate with the computed packed
    homogeneous solver output, rather than an externally supplied basis. -/
namespace Cryptopals.GCM64PackedSolverFallback

open Cryptopals.GCM64OptimizedSelection
open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM64HostSignatureRows
open Cryptopals.GCM64PackedBasisCertificate
open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.PackedAffineKernel
open Cryptopals.BinaryFreeColumns

def forcedMatrix (rows : List Nat) :
    Fin (16 * count rows) → Nat :=
  GCM64HostSignatureRows.forcedRows (vectors rows)

def solverState (rows : List Nat) :=
  Cryptopals.PackedAffineController.result 2176
    (forcedMatrix rows) (fun _ => 0)

theorem solverPrefix (rows : List Nat) :
    Cryptopals.BinaryColumnInvariant.Prefix
      (Cryptopals.PackedColumnController.view (solverState rows)) 2176 :=
  Cryptopals.PackedAffineController.result_prefix 2176
    (forcedMatrix rows) (fun _ => 0)

def freeCount (rows : List Nat) : Nat :=
  (freeList (pivots (solverState rows) (solverPrefix rows))).length

def solverBasis (rows : List Nat) : Fin (freeCount rows) → Nat :=
  basis (solverState rows) (solverPrefix rows)

def solverFreeColumns (rows : List Nat) :
    Fin (freeCount rows) → Fin 2176 :=
  freeColumn (solverState rows) (solverPrefix rows)

theorem solver_basis_bounded (rows : List Nat)
    (index : Fin (freeCount rows)) :
    solverBasis rows index < 2 ^ 2176 :=
  basis_bounded (solverState rows) (solverPrefix rows) index

theorem solver_basis_free_bit (rows : List Nat)
    (left right : Fin (freeCount rows)) :
    (solverBasis rows left).testBit (solverFreeColumns rows right).val =
      decide (left = right) :=
  Cryptopals.PackedAffineBasisFreeMinor.basis_free_bit
    (solverState rows) (solverPrefix rows) left right

theorem solver_basis_annihilates (rows : List Nat)
    (index : Fin (freeCount rows)) (row : Fin (16 * count rows)) :
    Cryptopals.GCMLengthExtension.manualPackedDot 2176
      (forcedMatrix rows row) (solverBasis rows index) = 0 := by
  have spans := Cryptopals.PackedAffineKernel.generated_original_kernel
    2176 (forcedMatrix rows) (fun _ => 0)
  have inSpan : unpackBits 2176 (solverBasis rows index) ∈
      Submodule.span (ZMod 2)
        (Set.range (fun free => unpackBits 2176 (solverBasis rows free))) :=
    Submodule.subset_span (Set.mem_range_self index)
  have inKernel' : unpackBits 2176 (solverBasis rows index) ∈
      LinearMap.ker (rowMap
        (fun row => unpackBits 2176 (forcedMatrix rows row))) := by
    rw [← spans]
    exact inSpan
  have inKernel : rowMap (unpackRows (forcedMatrix rows))
      (unpack (solverBasis rows index)) = 0 := inKernel'
  exact ((unpacked_kernel_iff (forcedMatrix rows)
    (solverBasis rows index) (solver_basis_bounded rows index)).mp inKernel) row

theorem solver_rank_nullity (rows : List Nat) :
    Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (unpackRows (forcedMatrix rows)))) +
        freeCount rows = 2176 := by
  have rank := Cryptopals.PackedAffineController.result_rank_exact
    2176 (forcedMatrix rows) (fun _ => 0)
  have nullity := rank_nullity (solverState rows) (solverPrefix rows)
  change Module.finrank (ZMod 2)
    (LinearMap.range (rowMap
      (fun row => unpackBits 2176 (forcedMatrix rows row)))) +
        freeCount rows = 2176
  rw [rank]
  exact nullity

theorem solver_fallback_valid (rows : List Nat)
    (active : 2 ≤ count rows) :
    Valid rows (Cryptopals.GCM64SourceWindowCertificate.proposal rows
      (solverBasis rows)) := by
  exact Cryptopals.GCM64SourceWindowCertificate.valid_of_certified_basis
    rows active (solverBasis rows) (solverFreeColumns rows)
    (solver_basis_bounded rows) (solver_basis_annihilates rows)
    (solver_basis_free_bit rows) (solver_rank_nullity rows)

end Cryptopals.GCM64PackedSolverFallback
