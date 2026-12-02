import SquareFreeSourceStructuralTrace63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Join the actual Yun emission recursion with the exact source call lists
for its initial GCD/quotient and active GCD/quotient pairs. The result
component follows the same square-free root branches as the source run. -/
namespace Cryptopals.SquareFreeYunExecutionWork63

open GF128WordPolynomial GF128WordDivision GF128WordSquareFree
open SquareFreeSource63 SquareFreeEmissionWork63
open SquareFreeGcdPairTrace63 SquareFreeYunDivisionRunWork63
open SquareFreeInitialDivisionWork63 SquareFreeMonicGCDWork63
open SquareFreeBitWork63 SquareFreeYunDivisionWork63
open GF128WordMonicGCDWork63 PolynomialEvenCoefficients63

def pairCells (pair : Pair) : Nat :=
  (monicGcdWithWork pair.1 pair.2).cells

def pairBits (pair : Pair) : Nat :=
  (monicGcdWithBitWork pair.1 pair.2).bitCharge

def layerWithWork (input : Input) : YunSource63.Result × Nat :=
  let state := YunSource63.initial input.value input.nonempty input.monic
  let emission := loopWithEmissionCells state
  let first : Pair := (input.value, derivativeWords input.value)
  (emission.1,
    emission.2 +
    (pairCells first + ((loopPairs state).map pairCells).sum) +
    (pairBits first + ((loopPairs state).map pairBits).sum) +
    ((loopStates state).map divisionCells).sum +
    ((loopStates state).map yunDivisionBitCharge).sum +
    initialCells input + initialBitCharge input)

theorem layer_result (input : Input) :
    (layerWithWork input).1 = extraction input := by
  simp only [layerWithWork, extraction]
  exact loop_with_emission_cells_result _

def terminalNode (current : YunSource63.Result × Nat) :
    SquareFreeSource63.Result × Nat :=
  (⟨StableMultiplicitySort63.sort current.1.entries,
    0, current.1.rounds⟩, current.2)

def recursiveNode (current : YunSource63.Result × Nat)
    (deeper : SquareFreeSource63.Result × Nat) :
    SquareFreeSource63.Result × Nat :=
  (⟨StableMultiplicitySort63.sort
      (current.1.entries ++ double deeper.1.entries),
    deeper.1.roots + 1, current.1.rounds + deeper.1.rounds⟩,
    current.2 + deeper.2)

def runWithYunWork (input : Input) : SquareFreeSource63.Result × Nat :=
  let current := layerWithWork input
  if remaining input = [1] then
    terminalNode current
  else if accepted : oddCheck (remaining input) = true then
    recursiveNode current (runWithYunWork (rootInput input))
  else False.elim (accepted (remaining_check input))
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem run_result (input : Input) :
    (runWithYunWork input).1 = run input := by
  rw [runWithYunWork, run]
  simp only [remaining_check, dite_true]
  split
  · unfold terminalNode
    dsimp only
    rw [layer_result]
  · unfold recursiveNode
    dsimp only
    rw [layer_result, run_result (rootInput input)]
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)


/-- The seven source-shaped Yun charges are accumulated on the same
    square-free root recursion as the result. -/
def namedYunCharge (input : Input) : Nat :=
  runEmissionCells input +
  totalMonicGcdCells input + totalGcdBitCharge input +
  totalDivisionCells input + totalYunDivisionBitCharge input +
  totalInitialCells input + totalInitialBitCharge input

theorem pair_cells_sum (values : List Pair) :
    (values.map pairCells).sum =
      (values.map fun pair => (monicGcdWithWork pair.1 pair.2).cells).sum := rfl

theorem pair_bits_sum (values : List Pair) :
    (values.map pairBits).sum =
      (values.map fun pair => (monicGcdWithBitWork pair.1 pair.2).bitCharge).sum := rfl
theorem run_charge_eq_named (input : Input) :
    (runWithYunWork input).2 = namedYunCharge input := by
  rw [runWithYunWork, namedYunCharge, runEmissionCells,
    totalMonicGcdCells, totalGcdBitCharge,
    totalDivisionCells, totalYunDivisionBitCharge,
    totalInitialCells, totalInitialBitCharge,
    runPairs, runStates, runInputs]
  simp only [remaining_check, dite_true]
  split
  · simp only [terminalNode, layerWithWork,
      List.map_cons, List.sum_cons, List.map_nil, List.sum_nil,
      pair_cells_sum, pair_bits_sum]
    unfold pairCells pairBits
    simp only [Prod.fst, Prod.snd]
    omega
  · have later := run_charge_eq_named (rootInput input)
    unfold namedYunCharge totalMonicGcdCells totalGcdBitCharge
      totalDivisionCells totalYunDivisionBitCharge
      totalInitialCells totalInitialBitCharge at later
    simp only [recursiveNode, layerWithWork,
      List.map_cons, List.sum_cons, List.map_append, List.sum_append,
      pair_cells_sum, pair_bits_sum]
    unfold pairCells pairBits
    simp only [Prod.fst, Prod.snd]
    omega
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)


/-- Paired result-preserving structural and Yun traces. The separate root
    field charge and source branch/control calls complete the square-free
    stage's named conservative charge. -/
def runWithFullSquareFreeWork (input : Input) :
    SquareFreeSource63.Result × Nat :=
  let yun := runWithYunWork input
  let structural :=
    SquareFreeSourceStructuralTrace63.runWithStructuralWork input
  (yun.1, yun.2 + structural.2 +
    SquareFreeRootBitWork63.rootRunBitCharge input +
    SquareFreeCoveredWork63.coveredControlCalls input)

theorem full_result (input : Input) :
    (runWithFullSquareFreeWork input).1 = run input := by
  exact run_result input

theorem full_charge_eq_covered (input : Input) :
    (runWithFullSquareFreeWork input).2 =
      SquareFreeCoveredWork63.coveredSquareFreeCharge input := by
  change (runWithYunWork input).2 +
      (SquareFreeSourceStructuralTrace63.runWithStructuralWork input).2 +
      SquareFreeRootBitWork63.rootRunBitCharge input +
      SquareFreeCoveredWork63.coveredControlCalls input = _
  rw [run_charge_eq_named,
    SquareFreeSourceStructuralTrace63.run_with_structural_work_charge]
  unfold namedYunCharge SquareFreeCoveredWork63.coveredSquareFreeCharge
    SquareFreeCoveredWork63.coveredUnitCharge
    SquareFreeCoveredWork63.coveredFieldBitCharge
  omega

theorem full_charge_le_degree (input : Input) :
    (runWithFullSquareFreeWork input).2 ≤
      SquareFreeCoveredWork63.coveredSquareFreeCap
        (denote input.value).natDegree := by
  rw [full_charge_eq_covered]
  exact SquareFreeCoveredWork63.covered_square_free_charge_le input

end Cryptopals.SquareFreeYunExecutionWork63