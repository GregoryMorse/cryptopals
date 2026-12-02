import PolynomialCheckedBranchBitTrace63
import PolynomialDdfSourceXorBudget63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Add every separately listed DDF XOR bit charge to the same active
source rounds as the field-bit and cell costs. -/
namespace Cryptopals.DdfCachedLoopFullBitTrace63

open DdfCachedState63 DdfCachedLoop63
open DdfCachedLoopBitTrace63 DdfCachedLoopTrace63
open PolynomialDdfSourceCallBudget63
open PolynomialDdfControlCellBudget63
open PolynomialDdfSchoolbookBudget63
open PolynomialDdfDirectDivisionBitBudget63
open PolynomialDdfSquareDivisionBitBudget63
open PolynomialDdfGcdBitBudget63
open PolynomialDdfAddXorBudget63
open PolynomialDdfSourceXorBudget63
open PolynomialDdfSquareDivisionXorBudget63

def listedRoundXorBits (state : State) : Nat :=
  128 * (sourceRoundAddWork bucketAddXors state +
    sourceRoundWork schoolbookXors state +
    sourceRoundSquareDivisionXors state +
    sourceRoundNonSquareXors state)

def listedLoopXorBits (state : State) : Nat := by
  if active : Running state then
    exact listedRoundXorBits state + listedLoopXorBits (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem listed_loop_xor_bits_eq (state : State) :
    listedLoopXorBits state =
      128 * (sourceLoopAddWork bucketAddXors state +
        sourceLoopWork schoolbookXors state +
        sourceLoopSquareDivisionXors state +
        sourceLoopNonSquareXors state) := by
  rw [listedLoopXorBits, sourceLoopAddWork, sourceLoopWork,
    sourceLoopSquareDivisionXors, sourceLoopNonSquareXors]
  split
  · rename_i active
    dsimp only [listedRoundXorBits]
    rw [listed_loop_xor_bits_eq (step state)]
    omega
  · simp
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def loopWithFullBitCells (state : State) : Report × Nat := by
  if active : Running state then
    let tail := loopWithFullBitCells (step state)
    exact (⟨if layer state = [1] then tail.1.entries
             else (layer state, state.algebra.degree) :: tail.1.entries,
           tail.1.finalState, tail.1.rounds + 1⟩,
          (runningWithCells state).2 +
            sourceRoundCells state + sourceRoundControlCells state +
            sourceRoundWork schoolbookBits state +
            sourceRoundDivisionBits state +
            sourceRoundSquareDivisionBits state +
            sourceRoundGcdBits state +
            listedRoundXorBits state + tail.2)
  else exact (⟨[], state, 0⟩, (runningWithCells state).2)
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_result (state : State) :
    (loopWithFullBitCells state).1 = loop state := by
  rw [loopWithFullBitCells, loop]
  split
  · rename_i active
    dsimp only
    rw [loop_result (step state)]
  · rfl
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_charge (state : State) :
    (loopWithFullBitCells state).2 =
      (loopWithBitCells state).2 + listedLoopXorBits state := by
  rw [loopWithFullBitCells, loopWithBitCells, listedLoopXorBits]
  split
  · rename_i active
    dsimp only
    rw [loop_charge (step state)]
    omega
  · rfl
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def factorDegreesWithFullBitCells (state : State) :
    List DdfCachedLoop63.Entry × Nat :=
  let traced := loopWithFullBitCells state
  let final := traced.1.finalState.algebra.current
  (traced.1.entries ++
      (if final = [1] then [] else [(final, final.length - 1)]),
    traced.2 + traced.1.entries.length + 2 * final.length + 4)

theorem factor_degrees_result (state : State) :
    (factorDegreesWithFullBitCells state).1 = factorDegrees state := by
  unfold factorDegreesWithFullBitCells factorDegrees
  dsimp only
  rw [loop_result]

theorem factor_degrees_charge (state : State) :
    (factorDegreesWithFullBitCells state).2 =
      (factorDegreesWithBitCells state).2 + listedLoopXorBits state := by
  unfold factorDegreesWithFullBitCells factorDegreesWithBitCells
  dsimp only
  rw [loop_result, DdfCachedLoopBitTrace63.loop_result, loop_charge]
  omega

end Cryptopals.DdfCachedLoopFullBitTrace63