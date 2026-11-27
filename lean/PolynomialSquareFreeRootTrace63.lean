import PolynomialFactorTraceEntry63
import SquareFreeRootBitWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000
set_option maxRecDepth 10000

namespace Cryptopals.PolynomialSquareFreeRootTrace63

open Polynomial GF128WordPolynomial GF128WordSquareFree
open GF128WordFullFactorization GF128WordMonicBitWork63
open SquareFreeSource63 SquareFreeRootBitWork63
open PolynomialSquareFreeTraceBridge63
open PolynomialFactorTraceEntry63 SquareFreeBitWork63
open PolynomialFactorCertificateBitEntry63

private theorem input_ext (left right : Input)
    (same : left.value = right.value) : left = right := by
  cases left with
  | mk leftValue leftNonempty leftCanonical leftMonic =>
    cases right with
    | mk rightValue rightNonempty rightCanonical rightMonic =>
      cases same
      rfl

/-- The recursive input is built from the coefficient-wise bit-costed square
root; its algebraic proof fields erase at runtime. -/
def rootInputWithBitWork (input : Input) : Input × Nat := by
  let rooted := squareRootTrimWithBitWork (remaining input)
  let base := rootInput input
  have same : rooted.1 = base.value := root_input_bit_result input
  have nonempty : trimWords rooted.1 ≠ [] := by
    rw [same]
    exact base.nonempty
  have canonical : trimWords rooted.1 = rooted.1 := by
    rw [same]
    exact base.canonical
  have monic : (denote rooted.1).Monic := by
    rw [same]
    exact base.monic
  exact (⟨rooted.1, nonempty, canonical, monic⟩, rooted.2)

theorem root_input_with_bit_result (input : Input) :
    (rootInputWithBitWork input).1 = rootInput input := by
  apply input_ext
  exact root_input_bit_result input

theorem root_input_with_bit_charge (input : Input) :
    (rootInputWithBitWork input).2 =
      (squareRootTrimWithBitWork (remaining input)).2 := rfl

/-- Paired output/work trace with the costed square root supplied to the
recursive call itself. -/
def tracedRunWithRoot (input : Input) : TracedRun × Nat :=
  let current := extraction input
  let first := (input.value, derivativeWords input.value)
  let initial := YunSource63.initial input.value input.nonempty input.monic
  if _unit : remaining input = [1] then
    (⟨current.entries, first :: SquareFreeGcdPairTrace63.loopPairs initial,
      SquareFreeYunDivisionRunWork63.loopStates initial⟩, 0)
  else
    let rooted := rootInputWithBitWork input
    let deeper := tracedRunWithRoot rooted.1
    (⟨current.entries ++ double deeper.1.entries,
       first :: (SquareFreeGcdPairTrace63.loopPairs initial ++
         deeper.1.gcdPairs),
       SquareFreeYunDivisionRunWork63.loopStates initial ++
         deeper.1.divisionStates⟩,
     rooted.2 + deeper.2)
  termination_by input.value.length
  decreasing_by
    rw [root_input_with_bit_result]
    exact root_strict input _unit

theorem root_trace_projections (input : Input) :
    (tracedRunWithRoot input).1 = tracedRun input ∧
      (tracedRunWithRoot input).2 = rootRunBitCharge input := by
  rw [tracedRunWithRoot, tracedRun, rootRunBitCharge]
  by_cases unit : remaining input = [1]
  · simp [unit]
  · have deeper := root_trace_projections (rootInput input)
    simp only [unit, dite_false, ite_false,
      root_input_with_bit_result, root_input_with_bit_charge]
    exact ⟨by rw [deeper.1], by rw [deeper.2]⟩
  termination_by input.value.length
  decreasing_by exact root_strict input unit

theorem checked_eq_root_trace_entries (input : Input) :
    squareFreeCheckedCertified input.value input.nonempty input.monic =
      some (tracedRunWithRoot input).1.entries := by
  rw [(root_trace_projections input).1]
  exact checked_eq_traced_entries input

def rootTraceBitCharge (input : Input) : Nat :=
  let run := tracedRunWithRoot input
  traceCharge run.1 + run.2

theorem root_trace_bit_charge_le_degree (input : Input) :
    rootTraceBitCharge input ≤
      (monicGcdBitCap ((denote input.value).natDegree + 2) *
          (5 * (denote input.value).natDegree + 1) +
        yunDivisionBitCap ((denote input.value).natDegree + 2) *
          (2 * (denote input.value).natDegree)) +
      4 * (127 * SquareFreeRootBitWork63.BitCap) *
        ((denote input.value).natDegree + 1) := by
  change traceCharge (tracedRunWithRoot input).1 +
    (tracedRunWithRoot input).2 ≤ _
  rw [(root_trace_projections input).1,
    (root_trace_projections input).2, trace_charge_run]
  exact Nat.add_le_add (traced_bit_charge_le_degree input)
    (root_run_bit_charge_le input)

/-- Feed the root-costed trace's accepted layers to the existing DDF/EDF. -/
def factorMonicFromRootTrace (input : Input) :
    List (GF128WordEDF.EDFBucket × Nat) × Nat :=
  let run := tracedRunWithRoot input
  let quality := squareFreeCheckedCertified_sound input.value input.nonempty
    input.monic run.1.entries (checked_eq_root_trace_entries input)
  (certifiedLayersRun run.1.entries quality.2.1 quality.2.2,
    traceCharge run.1 + run.2)

theorem factor_monic_from_root_trace_result (input : Input) :
    (factorMonicFromRootTrace input).1 =
      factorMonicWords input.value input.nonempty input.monic := by
  have same :
      (⟨(tracedRunWithRoot input).1.entries,
        checked_eq_root_trace_entries input⟩ :
        { layers : List (List GF128Bit.Word × Nat) //
          squareFreeCheckedCertified input.value input.nonempty input.monic =
            some layers }) =
        certifiedSquareFreeLayers input.value input.nonempty input.monic := by
    apply Subtype.ext
    exact Option.some.inj
      ((checked_eq_root_trace_entries input).symm.trans
        (certifiedSquareFreeLayers input.value input.nonempty input.monic).2)
  let assemble : { layers : List (List GF128Bit.Word × Nat) //
      squareFreeCheckedCertified input.value input.nonempty input.monic =
        some layers } → List (GF128WordEDF.EDFBucket × Nat) :=
    fun certified =>
      let quality := squareFreeCheckedCertified_sound input.value
        input.nonempty input.monic certified.1 certified.2
      certifiedLayersRun certified.1 quality.2.1 quality.2.2
  change assemble ⟨(tracedRunWithRoot input).1.entries,
      checked_eq_root_trace_entries input⟩ =
    assemble (certifiedSquareFreeLayers input.value input.nonempty input.monic)
  exact congrArg assemble same

theorem factor_monic_from_root_trace_charge_le (input : Input) :
    (factorMonicFromRootTrace input).2 ≤
      (monicGcdBitCap ((denote input.value).natDegree + 2) *
          (5 * (denote input.value).natDegree + 1) +
        yunDivisionBitCap ((denote input.value).natDegree + 2) *
          (2 * (denote input.value).natDegree)) +
      4 * (127 * SquareFreeRootBitWork63.BitCap) *
        ((denote input.value).natDegree + 1) := by
  change rootTraceBitCharge input ≤ _
  exact root_trace_bit_charge_le_degree input

def factorWordsFromRootTrace (value : List GF128Bit.Word)
    (nonempty : trimWords value ≠ []) :
    List (GF128WordEDF.EDFBucket × Nat) × Nat :=
  let normalized := monicWordsWithBitWork value
  let input := inputOfBitNormalization value nonempty normalized
    (monic_bit_result value)
  let factored := factorMonicFromRootTrace input
  (factored.1, normalized.bitCharge + factored.2)

theorem factor_words_from_root_trace_result (value : List GF128Bit.Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsFromRootTrace value nonempty).1 =
      factorWords value nonempty := by
  simp only [factorWordsFromRootTrace, factor_monic_from_root_trace_result,
    input_of_bit_normalization_value]
  rfl

theorem factor_words_from_root_trace_charge_le (value : List GF128Bit.Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsFromRootTrace value nonempty).2 ≤
      (value.length + 256) * (770 * 128) +
      monicGcdBitCap ((denote value).natDegree + 2) *
        (5 * (denote value).natDegree + 1) +
      yunDivisionBitCap ((denote value).natDegree + 2) *
        (2 * (denote value).natDegree) +
      4 * (127 * SquareFreeRootBitWork63.BitCap) *
        ((denote value).natDegree + 1) := by
  let normalized := monicWordsWithBitWork value
  let input := inputOfBitNormalization value nonempty normalized
    (monic_bit_result value)
  have normalization := monic_bit_charge_le_length value
  have decomposition := factor_monic_from_root_trace_charge_le input
  have degreeEq : (denote input.value).natDegree =
      (denote value).natDegree := by
    rw [input_of_bit_normalization_value,
      monic_words_degree_eq value nonempty]
  rw [degreeEq] at decomposition
  change normalized.bitCharge + (factorMonicFromRootTrace input).2 ≤ _
  calc
    _ ≤ (value.length + 256) * (770 * 128) +
          ((monicGcdBitCap ((denote value).natDegree + 2) *
              (5 * (denote value).natDegree + 1) +
            yunDivisionBitCap ((denote value).natDegree + 2) *
              (2 * (denote value).natDegree)) +
           4 * (127 * SquareFreeRootBitWork63.BitCap) *
             ((denote value).natDegree + 1)) :=
      Nat.add_le_add normalization decomposition
    _ = _ := by simp only [Nat.add_assoc]

theorem factor_words_from_root_trace_correct (value : List GF128Bit.Word)
    (nonempty : trimWords value ≠ []) :
    C (GF128Rabin.wordToField ((trimWords value).getLast nonempty)) *
        factorProduct (factorWordsFromRootTrace value nonempty).1 =
          denote value ∧
      ∀ entry ∈ (factorWordsFromRootTrace value nonempty).1,
        Irreducible (denote entry.1.value) ∧ 0 < entry.2 := by
  rw [factor_words_from_root_trace_result]
  exact factorWords_correct value nonempty

end Cryptopals.PolynomialSquareFreeRootTrace63
