import GCM64SourceRankCertificate

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! The source's row-by-row signature evaluator agrees with the packed
    controller signature for every allowed forced prefix. -/
namespace Cryptopals.GCM64SourceSignatureGeneral

open Cryptopals.GCM64OptimizedSelection
open Cryptopals.GCM64SourceRankCertificate
open Cryptopals.GCM64PackedGrayWindow
open Cryptopals.GCM64PackedDependency
open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCMLengthExtension

def sourceRowSignature (rows : List Nat) (level : Level)
    (tweak : Nat) : Nat :=
  packBooleanRow (fun index : Fin (remaining level * count rows) =>
    decide (manualPackedDot 2176 (suffixRows rows level index) tweak = 1))

theorem sourceRowSignature_eq_signature (rows : List Nat)
    (level : Level) (tweak : Nat) :
    sourceRowSignature rows level tweak =
      (signature rows level (BitVec.ofNat 2176 tweak)).toNat := by
  have predicates :
      (fun index : Fin (remaining level * count rows) =>
        decide (manualPackedDot 2176 (suffixRows rows level index) tweak = 1)) =
      (fun index : Fin (remaining level * count rows) =>
        decide (dotZ (suffixRows rows level index)
          (BitVec.ofNat 2176 tweak) = 1)) := by
    funext index
    have castEq := manualPackedDot_eq_dotZ
      (suffixRows rows level index) (BitVec.ofNat 2176 tweak)
    have nBound : manualPackedDot 2176
        (suffixRows rows level index) tweak < 2 := by
      unfold manualPackedDot
      exact Nat.mod_lt _ (by decide)
    have castEq' :
        ((manualPackedDot 2176
          (suffixRows rows level index) tweak : Nat) : ZMod 2) =
        dotZ (suffixRows rows level index) (BitVec.ofNat 2176 tweak) := by
      have sourceSame : manualPackedDot 2176
          (suffixRows rows level index) (BitVec.ofNat 2176 tweak).toNat =
          manualPackedDot 2176 (suffixRows rows level index) tweak := by
        unfold manualPackedDot
        simp only [BitVec.ofNat_toNat, BitVec.setWidth_eq]
      simpa only [sourceSame] using castEq
    have propEq :
        (manualPackedDot 2176 (suffixRows rows level index) tweak = 1) =
        (dotZ (suffixRows rows level index)
          (BitVec.ofNat 2176 tweak) = 1) := by
      apply propext
      constructor
      · intro one
        simpa [one] using castEq'.symm
      · intro one
        have castOne :
            ((manualPackedDot 2176
              (suffixRows rows level index) tweak : Nat) : ZMod 2) = 1 := by
          rw [castEq']
          exact one
        have zeroOrOne : manualPackedDot 2176
            (suffixRows rows level index) tweak = 0 ∨
            manualPackedDot 2176
              (suffixRows rows level index) tweak = 1 := by omega
        rcases zeroOrOne with zero | oneResult
        · simp [zero] at castOne
        · exact oneResult
    exact decide_eq_decide.mpr (Iff.of_eq propEq)
  simp only [sourceRowSignature, signature, packedRows, ← predicates]
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (packBooleanRow_lt_two_pow _)]

def sourceSignatureList (rows : List Nat) (proposal : Proposal) : List Nat :=
  List.ofFn (fun index : Fin proposal.entries.length =>
    sourceRowSignature rows proposal.level (proposal.entries.get index))

theorem sourceSignatureList_eq_windowSignatureList (rows : List Nat)
    (proposal : Proposal) :
    sourceSignatureList rows proposal = windowSignatureList rows proposal := by
  simp [sourceSignatureList, windowSignatureList, sourceRowSignature_eq_signature]

theorem valid_of_python_checked_source_signatures (rows : List Nat)
    (proposal : Proposal)
    (length : proposal.entries.length = width proposal.level)
    (bounded : ∀ index : Fin proposal.entries.length,
      0 < proposal.entries.get index ∧
        proposal.entries.get index < 2 ^ 2176)
    (forcedZero : ∀ index : Fin proposal.entries.length,
      ∀ equation : Fin (forced proposal.level * count rows),
        manualPackedDot 2176 (prefixRows rows proposal.level equation)
          (proposal.entries.get index) = 0)
    (rankChecked :
      (Cryptopals.HighestPivotScan.independentRows
        (remaining proposal.level * count rows)
        (sourceSignatureList rows proposal)).length = width proposal.level) :
    Valid rows proposal := by
  rw [sourceSignatureList_eq_windowSignatureList] at rankChecked
  exact valid_of_python_source_checks rows proposal
    length bounded forcedZero rankChecked

theorem valid_of_csharp_checked_source_signatures (rows : List Nat)
    (proposal : Proposal)
    (length : proposal.entries.length = width proposal.level)
    (bounded : ∀ index : Fin proposal.entries.length,
      0 < proposal.entries.get index ∧
        proposal.entries.get index < 2 ^ 2176)
    (forcedZero : ∀ index : Fin proposal.entries.length,
      ∀ equation : Fin (forced proposal.level * count rows),
        manualPackedDot 2176 (prefixRows rows proposal.level equation)
          (proposal.entries.get index) = 0)
    (rankChecked :
      (Cryptopals.PackedAffineController.result
        (remaining proposal.level * count rows)
        (sourceSignatureList rows proposal).get (fun _ => 0)).rank =
          width proposal.level) :
    Valid rows proposal := by
  rw [sourceSignatureList_eq_windowSignatureList] at rankChecked
  exact valid_of_csharp_source_checks rows proposal
    length bounded forcedZero rankChecked

end Cryptopals.GCM64SourceSignatureGeneral
