import GCM64HostSignatureRows
import GCM64PackedSignatureSpan

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! The packed integer returned by the host-shaped residual-row evaluator
denotes the same public signature as the linear row map. -/
namespace Cryptopals.GCM64PackedSignatureEffect

open Cryptopals.GCM64HostSignatureRows
open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64PackedBasisCertificate
open Cryptopals.GCM64PackedGrayWindow
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCMLengthExtension

def packedSignature {count : Nat}
    (candidates : Fin count → GF128Bit.Word) (tweak : Nat) : Nat :=
  (packedRows (residualRows candidates) (BitVec.ofNat 2176 tweak)).toNat

/-- The fallback's row-major loop packs one manually evaluated dot bit per
    candidate/output position, without using the optimized variable effects. -/
def sourceRowSignature {count : Nat}
    (candidates : Fin count → GF128Bit.Word) (tweak : Nat) : Nat :=
  packBooleanRow (fun index : Fin (16 * count) =>
    decide (manualPackedDot 2176 (residualRows candidates index) tweak = 1))

theorem sourceRowSignature_eq_packedSignature {count : Nat}
    (candidates : Fin count → GF128Bit.Word) (tweak : Nat) :
    sourceRowSignature candidates tweak = packedSignature candidates tweak := by
  have predicates :
      (fun index : Fin (16 * count) =>
        decide (manualPackedDot 2176 (residualRows candidates index) tweak = 1)) =
      (fun index : Fin (16 * count) =>
        decide (dotZ (residualRows candidates index)
          (BitVec.ofNat 2176 tweak) = 1)) := by
    funext index
    have castEq := manualPackedDot_eq_dotZ
      (residualRows candidates index) (BitVec.ofNat 2176 tweak)
    have nBound : manualPackedDot 2176
        (residualRows candidates index) tweak < 2 := by
      unfold manualPackedDot
      exact Nat.mod_lt _ (by decide)
    have castEq' :
        ((manualPackedDot 2176
          (residualRows candidates index) tweak : Nat) : ZMod 2) =
        dotZ (residualRows candidates index) (BitVec.ofNat 2176 tweak) := by
      have sourceSame : manualPackedDot 2176
          (residualRows candidates index) (BitVec.ofNat 2176 tweak).toNat =
          manualPackedDot 2176 (residualRows candidates index) tweak := by
        unfold manualPackedDot
        simp only [BitVec.ofNat_toNat, BitVec.setWidth_eq]
      simpa only [sourceSame] using castEq
    have propEq :
        (manualPackedDot 2176 (residualRows candidates index) tweak = 1) =
        (dotZ (residualRows candidates index)
          (BitVec.ofNat 2176 tweak) = 1) := by
      apply propext
      constructor
      · intro one
        simpa [one] using castEq'.symm
      · intro one
        have castOne :
            ((manualPackedDot 2176
              (residualRows candidates index) tweak : Nat) : ZMod 2) = 1 := by
          rw [castEq']
          exact one
        have zeroOrOne : manualPackedDot 2176
            (residualRows candidates index) tweak = 0 ∨
            manualPackedDot 2176
              (residualRows candidates index) tweak = 1 := by omega
        rcases zeroOrOne with zero | oneResult
        · simp [zero] at castOne
        · exact oneResult
    exact decide_eq_decide.mpr (Iff.of_eq propEq)
  simp only [sourceRowSignature, packedSignature, packedRows, ← predicates]
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (packBooleanRow_lt_two_pow _)]

theorem packedSignature_bounded {count : Nat}
    (candidates : Fin count → GF128Bit.Word) (tweak : Nat) :
    packedSignature candidates tweak < 2 ^ (16 * count) :=
  BitVec.isLt _

private theorem zmod_two_if_one (value : ZMod 2) :
    (if value = 1 then (1 : ZMod 2) else 0) = value := by
  have cases : value = 0 ∨ value = 1 := by
    fin_cases value
    · exact Or.inl rfl
    · exact Or.inr rfl
  rcases cases with rfl | rfl
  · simp
  · simp

theorem unpackBits_packedSignature {count : Nat}
    (candidates : Fin count → GF128Bit.Word) (tweak : Nat)
    (bounded : tweak < 2 ^ 2176) :
    unpackBits (16 * count) (packedSignature candidates tweak) =
      residualEffect candidates (unpack tweak) := by
  funext index
  change (if (packedSignature candidates tweak).testBit index.val then 1 else 0) =
    dot (unpack (residualRows candidates index)) (unpack tweak)
  rw [packedSignature, BitVec.testBit_toNat,
    packedRows_bit]
  have dotEq : dotZ (residualRows candidates index)
      (BitVec.ofNat 2176 tweak) =
      dot (unpack (residualRows candidates index)) (unpack tweak) := by
    rw [← manualPackedDot_eq_dotZ]
    have encoded : (BitVec.ofNat 2176 tweak).toNat = tweak := by
      rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt bounded]
    rw [encoded]
    exact manualPackedDot_eq_linear_dot _ _ bounded
  rw [dotEq]
  simp only [decide_eq_true_eq]
  exact zmod_two_if_one _

end Cryptopals.GCM64PackedSignatureEffect
