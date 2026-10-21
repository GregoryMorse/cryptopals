import RC4ReferenceHistogramLoop
import RC4ReferenceCalibration
import RC4BernoulliCalibration

/-! The fresh host calibration encrypts 32 known zero bytes under a new
16-byte key and increments the ciphertext bins at zero-based 15 and 31.
Both bytes are exactly the z16/z32 observations in the total theorem. -/

namespace Cryptopals.RC4MomentCalibrationHost

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

def knownPrefixCipher (key : Key) (position : Nat) : Byte :=
  RC4Core.encryptByte key position 0

theorem known_prefix_cipher_eq_stream (key : Key) (position : Nat) :
    knownPrefixCipher key position = RC4Core.keyByte key position := by
  change (0 : Byte) ^^^ RC4Core.keyByte key position =
    RC4Core.keyByte key position
  rw [Fin.xor_comm, Fin.xor_zero]

theorem z16_known_prefix (key : Key) :
    knownPrefixCipher key 15 = RC4Core.keyByte key 15 :=
  known_prefix_cipher_eq_stream key 15

theorem z32_known_prefix (key : Key) :
    knownPrefixCipher key 31 = RC4Core.keyByte key 31 :=
  known_prefix_cipher_eq_stream key 31

def observed {n : Nat} (keys : Fin n → Key)
    (position : Fin 2) (index : Fin n) : Byte :=
  knownPrefixCipher (keys index)
    (RC4ReferenceCalibration.outputPosition position)

def tally {n : Nat} (keys : Fin n → Key)
    (position : Fin 2) : Byte → Nat :=
  RC4ReferenceHistogramLoop.tally (observed keys position)

theorem observed_eq_model {n : Nat} (keys : Fin n → Key)
    (position : Fin 2) (index : Fin n) :
    observed keys position index = RC4Core.keyByte (keys index)
      (RC4ReferenceCalibration.outputPosition position) := by
  exact known_prefix_cipher_eq_stream _ _

theorem tally_eq_model {n : Nat} (keys : Fin n → Key)
    (position : Fin 2) (value : Byte) :
    tally keys position value =
      RC4BernoulliCalibration.binCount
        (fun index => RC4Core.keyByte (keys index)
          (RC4ReferenceCalibration.outputPosition position)) value := by
  rw [tally, RC4ReferenceHistogramLoop.tally_eq_histogram]
  simp only [RC4SampleHist.histogram, RC4BernoulliCalibration.binCount,
    observed, known_prefix_cipher_eq_stream]

theorem tally_total {n : Nat} (keys : Fin n → Key)
    (position : Fin 2) :
    (∑ value : Byte, tally keys position value) = n := by
  simp_rw [tally_eq_model]
  exact RC4BernoulliCalibration.bin_count_total _

end Cryptopals.RC4MomentCalibrationHost
