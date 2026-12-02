import PolynomialCheckedFactorBitTrace63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! A single cached-DDF recursion emits both the source's cell/controller
work and its schoolbook, division, square-division and GCD bit work on
the same active rounds. -/
namespace Cryptopals.DdfCachedLoopBitTrace63

open DdfCachedState63 DdfCachedLoop63
open DdfCachedLoopTrace63
open PolynomialDdfSourceCallBudget63
open PolynomialDdfControlCellBudget63
open PolynomialDdfSchoolbookBudget63
open PolynomialDdfDirectDivisionBitBudget63
open PolynomialDdfSquareDivisionBitBudget63
open PolynomialDdfGcdBitBudget63

def loopWithBitCells (state : State) : Report × Nat := by
  if active : Running state then
    let tail := loopWithBitCells (step state)
    exact (⟨if layer state = [1] then tail.1.entries
             else (layer state, state.algebra.degree) :: tail.1.entries,
           tail.1.finalState, tail.1.rounds + 1⟩,
          (runningWithCells state).2 +
            sourceRoundCells state + sourceRoundControlCells state +
            sourceRoundWork schoolbookBits state +
            sourceRoundDivisionBits state +
            sourceRoundSquareDivisionBits state +
            sourceRoundGcdBits state + tail.2)
  else exact (⟨[], state, 0⟩, (runningWithCells state).2)
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_result (state : State) :
    (loopWithBitCells state).1 = loop state := by
  rw [loopWithBitCells, loop]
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
    (loopWithBitCells state).2 =
      sourceLoopCells state + sourceLoopControlCells state +
      sourceLoopWork schoolbookBits state +
      sourceLoopDivisionBits state +
      sourceLoopSquareDivisionBits state +
      sourceLoopGcdBits state := by
  rw [loopWithBitCells, sourceLoopCells, sourceLoopControlCells,
    sourceLoopWork, sourceLoopDivisionBits,
    sourceLoopSquareDivisionBits, sourceLoopGcdBits]
  split
  · rename_i active
    dsimp only
    rw [loop_charge (step state)]
    omega
  · simp
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def factorDegreesWithBitCells (state : State) :
    List DdfCachedLoop63.Entry × Nat :=
  let traced := loopWithBitCells state
  let final := traced.1.finalState.algebra.current
  (traced.1.entries ++
      (if final = [1] then [] else [(final, final.length - 1)]),
    traced.2 + traced.1.entries.length + 2 * final.length + 4)

theorem factor_degrees_result (state : State) :
    (factorDegreesWithBitCells state).1 = factorDegrees state := by
  unfold factorDegreesWithBitCells factorDegrees
  dsimp only
  rw [loop_result]

theorem factor_degrees_charge (state : State) :
    (factorDegreesWithBitCells state).2 =
      sourceLoopCells state + sourceLoopControlCells state +
      sourceLoopWork schoolbookBits state +
      sourceLoopDivisionBits state +
      sourceLoopSquareDivisionBits state +
      sourceLoopGcdBits state + terminalOutputCells state := by
  unfold factorDegreesWithBitCells terminalOutputCells
  dsimp only
  rw [loop_result, loop_charge]
  omega

end Cryptopals.DdfCachedLoopBitTrace63