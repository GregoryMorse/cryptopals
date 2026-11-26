import SquareFreeEmissionWork63
import SquareFreeInitialDivisionWork63
import SquareFreeBitWork63
import SquareFreeRootBitWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreeCoveredWork63

open GF128WordPolynomial SquareFreeSource63

/-- Source-shaped list and primitive units. The primitive charge includes one
    unit per root word squaring; field bit units below conservatively charge
    those word operations again. -/
def coveredUnitCharge (input : Input) : Nat :=
  SquareFreePrimitiveRunWork63.primitiveRunWork input +
  SquareFreeMonicGCDWork63.totalMonicGcdCells input +
  SquareFreeInitialDivisionWork63.totalInitialCells input +
  SquareFreeYunDivisionRunWork63.totalDivisionCells input +
  SquareFreeSortCellWork63.sortCellWork input +
  SquareFreeCandidateListWork63.candidateRunCells input +
  SquareFreeEmissionWork63.runEmissionCells input

def coveredUnitCap (degree : Nat) : Nat :=
  let width := degree + 2
  544 * (degree + 1) +
    SquareFreeMonicGCDWork63.monicGcdCellCap degree * (5 * degree + 1) +
    (width * (width * width + 2 * width + 1)) * (degree + 1) +
    SquareFreeYunDivisionWork63.divisionCellCap width * (2 * degree) +
    4 * degree ^ 2 + 4 * degree + 6 * degree

theorem covered_unit_charge_le (input : Input) :
    coveredUnitCharge input ≤
      coveredUnitCap (denote input.value).natDegree := by
  have primitive := SquareFreePrimitiveRunWork63.primitive_run_work_le input
  have gcd := SquareFreeMonicGCDWork63.total_monic_gcd_cells_le input
  have initial := SquareFreeInitialDivisionWork63.total_initial_cells_le input
  have yun := SquareFreeYunDivisionRunWork63.total_division_cells_le input
  have sorting := SquareFreeSortCellWork63.whole_sort_cells_le input
  have candidates := SquareFreeCandidateListWork63.whole_candidate_cells_le input
  have emissions := SquareFreeEmissionWork63.run_emission_cells_le_degree input
  unfold coveredUnitCharge coveredUnitCap
  dsimp only [] at initial ⊢
  omega

/-- Source-shaped field bit charges for GCDs, the initial quotient, active
    Yun quotients, and recursive coefficient roots. -/
def coveredFieldBitCharge (input : Input) : Nat :=
  (SquareFreeBitWork63.totalGcdBitCharge input +
    SquareFreeBitWork63.totalYunDivisionBitCharge input) +
  SquareFreeInitialDivisionWork63.totalInitialBitCharge input +
  SquareFreeRootBitWork63.rootRunBitCharge input

def coveredFieldBitCap (degree : Nat) : Nat :=
  let width := degree + 2
  SquareFreeBitWork63.monicGcdBitCap width * (5 * degree + 1) +
    SquareFreeBitWork63.yunDivisionBitCap width * (2 * degree) +
    (width * ((width + 514) * GF128WordDivisionBitWork63.BitCap)) *
      (degree + 1) +
    4 * (127 * SquareFreeRootBitWork63.BitCap) * (degree + 1)

theorem covered_field_bit_charge_le (input : Input) :
    coveredFieldBitCharge input ≤
      coveredFieldBitCap (denote input.value).natDegree := by
  have gcdAndYun := SquareFreeBitWork63.total_square_free_bit_charge_le input
  have initial := SquareFreeInitialDivisionWork63.total_initial_bit_charge_le input
  have roots := SquareFreeRootBitWork63.root_run_bit_charge_le input
  unfold coveredFieldBitCharge coveredFieldBitCap
  dsimp only [] at initial ⊢
  omega

def coveredControlCalls (input : Input) : Nat :=
  SquareFreeDegreeBudget63.sortWork input +
    SquareFreeCandidateListWork63.candidateDoubleCalls input

def coveredControlCap (degree : Nat) : Nat :=
  2 * degree ^ 2 + 2 * degree

theorem covered_control_calls_le (input : Input) :
    coveredControlCalls input ≤
      coveredControlCap (denote input.value).natDegree := by
  have sorts := SquareFreeDegreeBudget63.whole_sort_comparisons input
  have doubles := SquareFreeCandidateListWork63.candidate_double_calls_le input
  unfold coveredControlCalls coveredControlCap
  omega

/-- Conservative aggregate: repeated charges for the same primitive are
    intentional, so this is an upper bound over the covered source operations. -/
def coveredSquareFreeCharge (input : Input) : Nat :=
  coveredUnitCharge input + coveredFieldBitCharge input +
    coveredControlCalls input

def coveredSquareFreeCap (degree : Nat) : Nat :=
  coveredUnitCap degree + coveredFieldBitCap degree +
    coveredControlCap degree

theorem covered_square_free_charge_le (input : Input) :
    coveredSquareFreeCharge input ≤
      coveredSquareFreeCap (denote input.value).natDegree := by
  have units := covered_unit_charge_le input
  have bits := covered_field_bit_charge_le input
  have control := covered_control_calls_le input
  unfold coveredSquareFreeCharge coveredSquareFreeCap
  omega

end Cryptopals.SquareFreeCoveredWork63
