import RC4SampleHist
import RC4BinConcentration
import RC4CorrelationMeasure

/-! Exact refinement from a finite array of samples to the range-count
    representation used by the Hoeffding theorem. -/
namespace Cryptopals.RC4CountRangeBridge

abbrev Byte := Fin 256
abbrev Key := RC4Core.Key
abbrev HistogramIndex := RC4CorrelationJoint.HistogramIndex

def extend {n : Nat} (samples : Fin n → Byte) (i : Nat) : Byte :=
  if below : i < n then samples ⟨i, below⟩ else 0

theorem count_range_eq_histogram {n : Nat} (samples : Fin n → Byte)
    (value : Byte) :
    RC4BinConcentration.byteCountRange (extend samples) n value =
      RC4SampleHist.histogram samples value := by
  classical
  unfold RC4BinConcentration.byteCountRange RC4SampleHist.histogram
  apply Finset.card_bij
    (fun i hi => (⟨i, Finset.mem_range.mp (Finset.mem_filter.mp hi).1⟩ : Fin n))
  · intro i hi
    have member := (Finset.mem_filter.mp hi).2
    simp only [Finset.mem_filter, Finset.mem_univ, true_and]
    simpa [extend, Finset.mem_range.mp (Finset.mem_filter.mp hi).1] using member
  · intro i₁ hi₁ i₂ hi₂ equal
    exact congrArg Fin.val equal
  · intro j hj
    refine ⟨j.val, ?_, ?_⟩
    · simp only [Finset.mem_filter, Finset.mem_range]
      refine ⟨j.isLt, ?_⟩
      have sampled : samples j = value := by simpa using (Finset.mem_filter.mp hj).2
      simpa [extend, j.isLt] using sampled
    · rfl

def keysAt {n : Nat} (runs : Fin 17 → Fin n → Key)
    (index : HistogramIndex) : Fin n → Key :=
  match index with
  | .inl position => runs ⟨(RC4SampleHist.runIndex position).val, by omega⟩
  | .inr _ => runs 16

def runAt (index : HistogramIndex) : Fin 17 :=
  match index with
  | .inl position => ⟨(RC4SampleHist.runIndex position).val, by omega⟩
  | .inr _ => 16

theorem keys_at_run {n : Nat} (runs : Fin 17 → Fin n → Key)
    (index : HistogramIndex) : keysAt runs index = runs (runAt index) := by
  cases index <;> rfl

def streamAt (index : HistogramIndex) : Nat :=
  match index with
  | .inl position => RC4SampleHist.streamIndex position
  | .inr calibration => if calibration.val = 0 then 15 else 31

def sampleBytes {n : Nat} (runs : Fin 17 → Fin n → Key)
    (index : HistogramIndex) : Fin n → Byte :=
  fun i => RC4Core.keyByte (keysAt runs index i) (streamAt index)

theorem counts_at_eq_histogram {n : Nat}
    (runs : Fin 17 → Fin n → Key) (index : HistogramIndex)
    (value : Byte) :
    RC4CorrelationMeasure.countsAt
      (fun _ : Unit => RC4SampleHist.cookieCounts runs)
      (fun _ : Unit => RC4SampleHist.calibrationCounts runs)
      () index value = RC4SampleHist.histogram (sampleBytes runs index) value := by
  cases index <;> rfl

theorem modeled_counts_eq_range {Ω : Type*} {n : Nat}
    (runs : Ω → Fin 17 → Fin n → Key)
    (outcome : Ω) (index : HistogramIndex) (value : Byte) :
    RC4CorrelationMeasure.countsAt
      (fun outcome position => RC4SampleHist.cookieCounts (runs outcome) position)
      (fun outcome calibration => RC4SampleHist.calibrationCounts (runs outcome) calibration)
      outcome index value =
        RC4BinConcentration.byteCountRange
          (fun i => extend (sampleBytes (runs outcome) index) i) n value := by
  calc
    _ = RC4SampleHist.histogram (sampleBytes (runs outcome) index) value := by
      cases index <;> rfl
    _ = _ := (count_range_eq_histogram (sampleBytes (runs outcome) index) value).symm

end Cryptopals.RC4CountRangeBridge
