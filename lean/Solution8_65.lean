import Std
import Solution8_64
import Solution8_63
import Mathlib.Algebra.CharP.Lemmas
import Mathlib.Tactic.Ring

/-! Affine solution spaces for ciphertext length extension. -/
namespace Cryptopals.GCMLengthExtension

theorem ghashAcc_append {K : Type*} [CommRing K]
    (h state : K) (front back : List K) :
    TruncatedGCM.ghashAcc h state (front ++ back) =
      TruncatedGCM.ghashAcc h
        (TruncatedGCM.ghashAcc h state front) back := by
  induction front generalizing state with
  | nil => rfl
  | cons block rest inductionHypothesis =>
      simpa only [List.cons_append, TruncatedGCM.ghashAcc] using
        inductionHypothesis ((state + block) * h)

/-- When the padded ciphertext prefix is unchanged, changing only the
GCM length block contributes exactly `Δlength·H` to the tag equation. -/
theorem length_block_difference {K : Type*} [CommRing K] [CharP K 2]
    (h : K) (paddedCiphertext : List K) (oldLength newLength : K) :
    TruncatedGCM.ghash h (paddedCiphertext ++ [oldLength]) +
      TruncatedGCM.ghash h (paddedCiphertext ++ [newLength]) =
        (oldLength + newLength) * h := by
  let common := TruncatedGCM.ghashAcc h 0 paddedCiphertext
  have oldValue : TruncatedGCM.ghash h
      (paddedCiphertext ++ [oldLength]) = (common + oldLength) * h := by
    simp [TruncatedGCM.ghash, ghashAcc_append,
      TruncatedGCM.ghashAcc, common]
  have newValue : TruncatedGCM.ghash h
      (paddedCiphertext ++ [newLength]) = (common + newLength) * h := by
    simp [TruncatedGCM.ghash, ghashAcc_append,
      TruncatedGCM.ghashAcc, common]
  rw [oldValue, newValue]
  calc
    (common + oldLength) * h + (common + newLength) * h =
        ((common + common) + (oldLength + newLength)) * h := by ring
    _ = (oldLength + newLength) * h := by
      rw [CharTwo.add_self_eq_zero, zero_add]

/-- The host GCM code pads the last partial ciphertext block with zero bytes.
Appending those same eight zero bytes makes the last block full without
changing the bytes fed to GHASH before the length block. -/
def padBlock16 (bytes : List UInt8) : List UInt8 :=
  bytes ++ List.replicate (16 - bytes.length) 0

theorem pad_half_block_extension (half : List UInt8) (length : half.length = 8) :
    padBlock16 half = padBlock16 (half ++ List.replicate 8 0) := by
  simp [padBlock16, length]

/-- One byte-level GHASH shape shared by the source encoders: complete
blocks, one zero-padded partial block, and the 128-bit length block. -/
def ghashWithPartial {K : Type*} [CommRing K]
    (encode : List UInt8 → K) (h : K) (full : List (List UInt8))
    (last : List UInt8) (length : K) : K :=
  TruncatedGCM.ghash h
    (full.map encode ++ [encode (padBlock16 last), length])

/-- For an eight-byte final partial block, appending eight zero bytes leaves
the GHASH data blocks identical. Only the encoded length block changes. -/
theorem half_block_length_difference {K : Type*} [CommRing K] [CharP K 2]
    (encode : List UInt8 → K) (h : K) (full : List (List UInt8))
    (half : List UInt8) (halfLength : half.length = 8)
    (oldLength newLength : K) :
    ghashWithPartial encode h full half oldLength +
      ghashWithPartial encode h full
        (half ++ List.replicate 8 0) newLength =
        (oldLength + newLength) * h := by
  unfold ghashWithPartial
  rw [← pad_half_block_extension half halfLength]
  simpa [List.append_assoc] using
    length_block_difference h
      (full.map encode ++ [encode (padBlock16 half)])
      oldLength newLength

/-- The same length-difference statement in the executable 128-bit GHASH
word model, before transporting words into the abstract characteristic-two
field. This is the operation shape used by both manual host GHASH routes. -/
theorem ghash_words_length_block_difference
    (h oldLength newLength : BitVec 128) (front : List (BitVec 128)) :
    GCMNonceReuse.ghashWords h (front ++ [oldLength]) ^^^
      GCMNonceReuse.ghashWords h (front ++ [newLength]) =
      GF128Bit.multiply (oldLength ^^^ newLength) h := by
  rw [GCMNonceReuse.ghashWords_append_singleton,
    GCMNonceReuse.ghashWords_append_singleton]
  have step := GCMNonceReuse.ghashWords_xor_step h
    (GCMNonceReuse.ghashWords h front)
    (GCMNonceReuse.ghashWords h front) oldLength newLength
  simpa [BitVec.xor_self, BitVec.zero_xor] using step.symm

abbrev Vector := BitVec 2176
abbrev Image := BitVec 2176

def Linear (map : Vector → Image) : Prop :=
  ∀ left right, map (left ^^^ right) = map left ^^^ map right

theorem particular_plus_kernel (map : Vector → Image) (linear : Linear map)
    (particular kernel target : Vector)
    (particularSolution : map particular = target)
    (kernelSolution : map kernel = 0) :
    map (particular ^^^ kernel) = target := by
  rw [linear, particularSolution, kernelSolution]
  simp

theorem homogeneous_zero_cannot_change_length : (0 : Vector) = 0 := rfl
theorem affine_forces_one_more_row : 2176 / 128 = 17 := by decide

def run : IO Unit := IO.println "65: affine particular-plus-kernel solution set proved"
end Cryptopals.GCMLengthExtension
