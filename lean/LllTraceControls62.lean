import LllComputedTrace62
import Mathlib.Data.Fin.VecNotation
import Mathlib.Tactic.FinCases

set_option autoImplicit false

/-! Kernel-reduced positive and rejection controls for the decision
checker: both half signs, zero skips, missing decisions, wrong branches,
unfinished schedules and extra rounds. These are small exact mathematical
examples; the full published numerical schedule is a separate certificate. -/
namespace Cryptopals.LllTraceControls62

open LllReductionState62 LllStateInitialization62 LllIterationTrace62

def positiveBasis : Fin 2 → Fin 2 → Int := ![![2, 0], ![1, 1]]
def negativeBasis : Fin 2 → Fin 2 → Int := ![![2, 0], ![-1, 1]]
def zeroBasis : Fin 2 → Fin 2 → Int := ![![1, 0], ![0, 2]]

def first : Round 2 := ⟨1, [(0, 1)], true⟩
def second : Round 2 := ⟨1, [(0, -1)], false⟩

def accepts (basis : Fin 2 → Fin 2 → Int) (records : List (Round 2)) : Bool :=
  (LllTraceVerification62.check (initialState basis) 1 records).isSome

theorem positive_half_accepts : accepts positiveBasis [first, second] = true := by decide +kernel

theorem negative_half_accepts : accepts negativeBasis [⟨1, [(0, -1)], true⟩, ⟨1, [(0, 1)], false⟩] = true := by decide +kernel

theorem half_toward_zero_rejected : accepts positiveBasis [⟨1, [(0, 0)], true⟩, second] = false := by decide +kernel

theorem negative_half_toward_zero_rejected :
    accepts negativeBasis [⟨1, [(0, 0)], true⟩, ⟨1, [(0, 1)], false⟩] = false := by decide +kernel

theorem missing_decision_rejected : accepts positiveBasis [⟨1, [], true⟩, second] = false := by decide +kernel

theorem extra_decision_rejected : accepts positiveBasis [⟨1, [(0, 1), (0, 0)], true⟩, second] = false := by decide +kernel

theorem wrong_index_rejected : accepts positiveBasis [⟨1, [(1, 1)], true⟩, second] = false := by decide +kernel

theorem wrong_multiple_rejected : accepts positiveBasis [⟨1, [(0, -1)], true⟩, second] = false := by decide +kernel

theorem wrong_forward_rejected : accepts positiveBasis [⟨1, [(0, 1)], false⟩, second] = false := by decide +kernel

theorem wrong_swap_rejected : accepts positiveBasis [first, ⟨1, [(0, -1)], true⟩] = false := by decide +kernel

theorem unfinished_rejected : accepts positiveBasis [first] = false := by decide +kernel

theorem extra_round_rejected : accepts positiveBasis [first, second, second] = false := by decide +kernel

theorem row_zero_rejected : accepts positiveBasis [⟨0, [], false⟩] = false := by decide +kernel

theorem zero_decision_accepts : accepts zeroBasis [⟨1, [(0, 0)], false⟩] = true := by decide +kernel

theorem omitted_zero_rejected : accepts zeroBasis [⟨1, [], false⟩] = false := by decide +kernel

theorem zero_emits_no_operation :
    LllTraceVerification62.instructions ([⟨1, [(0, 0)], false⟩] : List (Round 2)) = [] := rfl

theorem checked_iterations :
    ((LllTraceVerification62.check (initialState positiveBasis) 1 [first, second]).getD (initialState positiveBasis, 0)).2 = 2 := by
  decide +kernel

theorem checked_rows :
    ((LllTraceVerification62.check (initialState positiveBasis) 1 [first, second]).getD (initialState positiveBasis, 0)).1.basis =
      ![![-1, 1], ![1, 1]] := by
  funext row column
  fin_cases row <;> fin_cases column <;> decide +kernel

end Cryptopals.LllTraceControls62
