import PolynomialSquareFreeTraceBridge63
import GF128WordMonicBitWork63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialFactorTraceEntry63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordSquareFree
open GF128WordFullFactorization GF128WordMonicBitWork63
open SquareFreeSource63 SquareFreeBitWork63
open PolynomialSquareFreeTraceBridge63
open PolynomialSquareFreeSourceBridge63
open PolynomialFactorCertificateBitEntry63

abbrev Word := GF128Bit.Word

def traceCharge (trace : TracedRun) : Nat :=
  ((trace.gcdPairs.map fun pair =>
    (monicGcdWithBitWork pair.1 pair.2).bitCharge).sum) +
  ((trace.divisionStates.map yunDivisionBitCharge).sum)

theorem trace_charge_run (input : Input) :
    traceCharge (tracedRun input) = tracedBitCharge input := rfl

theorem traced_certified_layers_eq (input : Input) :
    (⟨(tracedRun input).entries, checked_eq_traced_entries input⟩ :
      { layers : List (List Word × Nat) //
        squareFreeCheckedCertified input.value input.nonempty input.monic =
          some layers }) =
      certifiedSquareFreeLayers input.value input.nonempty input.monic := by
  apply Subtype.ext
  exact Option.some.inj
    ((checked_eq_traced_entries input).symm.trans
      (certifiedSquareFreeLayers input.value input.nonempty input.monic).2)

/-- Factor the accepted traced layers directly. The correctness evidence
erases, so the executable route needs no duplicate certificate pass. -/
def factorMonicFromTrace (input : Input) :
    List (GF128WordEDF.EDFBucket × Nat) × Nat :=
  let trace := tracedRun input
  let quality := squareFreeCheckedCertified_sound input.value
    input.nonempty input.monic trace.entries (checked_eq_traced_entries input)
  (certifiedLayersRun trace.entries quality.2.1 quality.2.2,
    traceCharge trace)

theorem factor_monic_from_trace_result (input : Input) :
    (factorMonicFromTrace input).1 =
      factorMonicWords input.value input.nonempty input.monic := by
  let run : { layers : List (List Word × Nat) //
      squareFreeCheckedCertified input.value input.nonempty input.monic =
        some layers } → List (GF128WordEDF.EDFBucket × Nat) :=
    fun certified =>
      let quality := squareFreeCheckedCertified_sound input.value
        input.nonempty input.monic certified.1 certified.2
      certifiedLayersRun certified.1 quality.2.1 quality.2.2
  change run ⟨(tracedRun input).entries, checked_eq_traced_entries input⟩ =
    run (certifiedSquareFreeLayers input.value input.nonempty input.monic)
  exact congrArg run (traced_certified_layers_eq input)

theorem factor_monic_from_trace_charge_le (input : Input) :
    (factorMonicFromTrace input).2 ≤
      monicGcdBitCap ((denote input.value).natDegree + 2) *
        (5 * (denote input.value).natDegree + 1) +
      yunDivisionBitCap ((denote input.value).natDegree + 2) *
        (2 * (denote input.value).natDegree) := by
  change traceCharge (tracedRun input) ≤ _
  rw [trace_charge_run]
  exact traced_bit_charge_le_degree input

def inputOfBitNormalization (value : List Word)
    (nonempty : trimWords value ≠ [])
    (normalized : MonicBitWork)
    (same : normalized.result = monicWords value) : Input := by
  have monic : (denote normalized.result).Monic := by
    rw [same]
    exact monicWords_is_monic value nonempty
  exact {
    value := normalized.result
    nonempty := trimWords_nonempty_of_denote_nonzero _ monic.ne_zero
    canonical := by rw [same]; exact monicWords_canonical value
    monic := monic
  }

theorem input_of_bit_normalization_value (value : List Word)
    (nonempty : trimWords value ≠ [])
    (normalized : MonicBitWork)
    (same : normalized.result = monicWords value) :
    (inputOfBitNormalization value nonempty normalized same).value =
      monicWords value := same

/-- Public source-shaped alternate: costed monic normalization, then the
paired square-free layer and work-trace execution, then the same DDF/EDF. -/
def factorWordsFromTrace (value : List Word)
    (nonempty : trimWords value ≠ []) :
    List (GF128WordEDF.EDFBucket × Nat) × Nat :=
  let normalized := monicWordsWithBitWork value
  let input := inputOfBitNormalization value nonempty normalized
    (monic_bit_result value)
  let factored := factorMonicFromTrace input
  (factored.1, normalized.bitCharge + factored.2)

theorem factor_words_from_trace_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsFromTrace value nonempty).1 = factorWords value nonempty := by
  simp only [factorWordsFromTrace, factor_monic_from_trace_result,
    input_of_bit_normalization_value]
  rfl

theorem factor_words_from_trace_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsFromTrace value nonempty).2 ≤
      (value.length + 256) * (770 * 128) +
      monicGcdBitCap ((denote value).natDegree + 2) *
        (5 * (denote value).natDegree + 1) +
      yunDivisionBitCap ((denote value).natDegree + 2) *
        (2 * (denote value).natDegree) := by
  let normalized := monicWordsWithBitWork value
  let input := inputOfBitNormalization value nonempty normalized
    (monic_bit_result value)
  have normalization := monic_bit_charge_le_length value
  have decomposition := factor_monic_from_trace_charge_le input
  have degreeEq : (denote input.value).natDegree =
      (denote value).natDegree := by
    rw [input_of_bit_normalization_value,
      monic_words_degree_eq value nonempty]
  rw [degreeEq] at decomposition
  change normalized.bitCharge + (factorMonicFromTrace input).2 ≤ _
  calc
    _ ≤ (value.length + 256) * (770 * 128) +
          (monicGcdBitCap ((denote value).natDegree + 2) *
            (5 * (denote value).natDegree + 1) +
           yunDivisionBitCap ((denote value).natDegree + 2) *
            (2 * (denote value).natDegree)) :=
      Nat.add_le_add normalization decomposition
    _ = _ := by simp only [Nat.add_assoc]

theorem factor_words_from_trace_correct (value : List Word)
    (nonempty : trimWords value ≠ []) :
    C (GF128Rabin.wordToField ((trimWords value).getLast nonempty)) *
        factorProduct (factorWordsFromTrace value nonempty).1 = denote value ∧
      ∀ entry ∈ (factorWordsFromTrace value nonempty).1,
        Irreducible (denote entry.1.value) ∧ 0 < entry.2 := by
  rw [factor_words_from_trace_result]
  exact factorWords_correct value nonempty

end Cryptopals.PolynomialFactorTraceEntry63
