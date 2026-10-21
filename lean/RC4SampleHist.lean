import RC4Core
import RC4CorrelationJoint

/-! The 17-run z16/z32 sampling layout for a 30-byte cookie. One key is
    drawn per query, while a run may use both RC4 positions. -/
namespace Cryptopals.RC4SampleHist

open Cryptopals.RC4Core

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key
abbrev Histogram := Byte → Nat

def histogram {n : Nat} (samples : Fin n → Byte) (value : Byte) : Nat :=
  ((Finset.univ : Finset (Fin n)).filter fun i => samples i = value).card

theorem histogram_sum {n : Nat} (samples : Fin n → Byte) :
    (∑ value : Byte, histogram samples value) = n := by
  classical
  simpa [histogram] using
    (Finset.sum_card_fiberwise_eq_card_filter
      (Finset.univ : Finset (Fin n)) (Finset.univ : Finset Byte) samples)

def keyHistogram {n : Nat} (keys : Fin n → Key)
    (position : Nat) : Histogram :=
  histogram (fun i => keyByte (keys i) position)

def ciphertextHistogram {n : Nat} (keys : Fin n → Key)
    (position : Nat) (plaintext : Byte) : Histogram :=
  histogram (fun i => encryptByte (keys i) position plaintext)

theorem ciphertext_histogram_shift {n : Nat} (keys : Fin n → Key)
    (position : Nat) (plaintext ciphertext : Byte) :
    ciphertextHistogram keys position plaintext ciphertext =
      keyHistogram keys position (ciphertext ^^^ plaintext) := by
  unfold ciphertextHistogram keyHistogram histogram
  apply congrArg Finset.card
  ext index
  simp only [Finset.mem_filter, Finset.mem_univ, true_and]
  rw [Fin.xor_comm ciphertext plaintext]
  exact encryptByte_eq_iff_keyByte_eq (keys index) position plaintext ciphertext

def alignment (position : Fin 30) : Fin 2 :=
  if position.val < 16 then 0 else 1

def runIndex (position : Fin 30) : Fin 16 :=
  ⟨position.val % 16, Nat.mod_lt _ (by decide)⟩

def streamIndex (position : Fin 30) : Nat :=
  if position.val < 16 then 15 else 31

def prefixLength (position : Fin 30) : Nat :=
  15 - (runIndex position).val

/-- Both the z16 and z32 query groups place their selected cookie byte at
    the sampled RC4 output position. -/
theorem prefix_places_cookie (position : Fin 30) :
    prefixLength position + position.val = streamIndex position := by
  unfold prefixLength runIndex streamIndex
  by_cases early : position.val < 16
  · simp [early, Nat.mod_eq_of_lt early]
    omega
  · have bounded : position.val < 30 := position.isLt
    have reduced : position.val % 16 = position.val - 16 := by omega
    simp [early, reduced]
    omega

/-- Sixteen alignments each consume n fresh keys. A seventeenth run uses n
    fresh keys to calibrate z16 and z32 together. -/
def cookieCounts {n : Nat} (runs : Fin 17 → Fin n → Key)
    (position : Fin 30) : Histogram :=
  keyHistogram (runs ⟨(runIndex position).val, by omega⟩) (streamIndex position)

def cookieCipherCounts {n : Nat} (runs : Fin 17 → Fin n → Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) : Histogram :=
  ciphertextHistogram (runs ⟨(runIndex position).val, by omega⟩)
    (streamIndex position) (cookie position)

theorem cookie_cipher_counts_shift {n : Nat}
    (runs : Fin 17 → Fin n → Key) (cookie : Fin 30 → Byte)
    (position : Fin 30) (ciphertext : Byte) :
    cookieCipherCounts runs cookie position ciphertext =
      cookieCounts runs position (ciphertext ^^^ cookie position) := by
  exact ciphertext_histogram_shift _ _ _ _

def calibrationCounts {n : Nat} (runs : Fin 17 → Fin n → Key)
    (index : Fin 2) : Histogram :=
  keyHistogram (runs 16) (if index.val = 0 then 15 else 31)

theorem calibration_counts_sum {n : Nat}
    (runs : Fin 17 → Fin n → Key) (index : Fin 2) :
    (∑ value : Byte, calibrationCounts runs index value) = n := by
  exact histogram_sum _

theorem cookie_counts_sum {n : Nat}
    (runs : Fin 17 → Fin n → Key) (position : Fin 30) :
    (∑ value : Byte, cookieCounts runs position value) = n := by
  exact histogram_sum _

theorem alignment_stream_index (position : Fin 30) :
    (if (alignment position).val = 0 then 15 else 31) =
      streamIndex position := by
  by_cases early : position.val < 16 <;>
    simp [alignment, streamIndex, early]

end Cryptopals.RC4SampleHist
