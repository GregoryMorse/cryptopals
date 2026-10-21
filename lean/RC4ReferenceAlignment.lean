import RC4SampleHist
import RC4Likelihood

/-! The fixed-reference Challenge 56 route uses sixteen alignment runs
    and no calibration run. The same key draw within one query may serve
    both sampled positions, while each cookie byte has its own aligned
    z16 or z32 histogram. -/
namespace Cryptopals.RC4ReferenceAlignment

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key

def sampleBytes {n : Nat} (runs : Fin 16 → Fin n → Key)
    (position : Fin 30) (i : Fin n) : Byte :=
  RC4Core.keyByte (runs (RC4SampleHist.runIndex position) i)
    (RC4SampleHist.streamIndex position)

def keystreamCounts {n : Nat} (runs : Fin 16 → Fin n → Key)
    (position : Fin 30) : Byte → Nat :=
  RC4SampleHist.histogram (sampleBytes runs position)

def ciphertextCounts {n : Nat} (runs : Fin 16 → Fin n → Key)
    (cookie : Fin 30 → Byte) (position : Fin 30) : Byte → Nat :=
  RC4SampleHist.histogram (fun i =>
    RC4Core.encryptByte
      (runs (RC4SampleHist.runIndex position) i)
      (RC4SampleHist.streamIndex position) (cookie position))

theorem ciphertext_counts_shift {n : Nat}
    (runs : Fin 16 → Fin n → Key) (cookie : Fin 30 → Byte)
    (position : Fin 30) (ciphertext : Byte) :
    ciphertextCounts runs cookie position ciphertext =
      keystreamCounts runs position (ciphertext ^^^ cookie position) := by
  unfold ciphertextCounts keystreamCounts sampleBytes RC4SampleHist.histogram
  apply congrArg Finset.card
  ext index
  simp only [Finset.mem_filter, Finset.mem_univ, true_and]
  rw [Fin.xor_comm ciphertext (cookie position)]
  exact RC4Core.encryptByte_eq_iff_keyByte_eq
    (runs (RC4SampleHist.runIndex position) index)
    (RC4SampleHist.streamIndex position) (cookie position) ciphertext

theorem ciphertext_counts_eq_shifted {n : Nat}
    (runs : Fin 16 → Fin n → Key) (cookie : Fin 30 → Byte)
    (position : Fin 30) :
    ciphertextCounts runs cookie position =
      RC4Likelihood.shifted (keystreamCounts runs position)
        (cookie position) := by
  funext ciphertext
  exact ciphertext_counts_shift runs cookie position ciphertext

theorem keystream_counts_sum {n : Nat}
    (runs : Fin 16 → Fin n → Key) (position : Fin 30) :
    (∑ value : Byte, keystreamCounts runs position value) = n :=
  RC4SampleHist.histogram_sum _

theorem ciphertext_counts_sum {n : Nat}
    (runs : Fin 16 → Fin n → Key) (cookie : Fin 30 → Byte)
    (position : Fin 30) :
    (∑ value : Byte, ciphertextCounts runs cookie position value) = n :=
  RC4SampleHist.histogram_sum _

end Cryptopals.RC4ReferenceAlignment
