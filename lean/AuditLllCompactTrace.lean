import LllCompactTrace62
import Mathlib.Data.Fin.VecNotation
import Mathlib.Tactic.FinCases

set_option autoImplicit false

namespace Cryptopals.LllCompactTraceControls62

open LllReductionState62 (rationalize)
open LllRowReplay62 (Step)

private def basis : Fin 2 → Fin 2 → Int := ![![2, 0], ![1, 1]]

private theorem independent : LinearIndependent Rat (fun row => rationalize (basis row)) := by
  apply Fintype.linearIndependent_iff.mpr
  intro weights vanishes row
  have left := congrFun vanishes (0 : Fin 2)
  have right := congrFun vanishes (1 : Fin 2)
  simp [basis, rationalize, Fin.sum_univ_two, Pi.smul_apply, smul_eq_mul] at left right
  fin_cases row
  · change weights 0 = 0
    linarith
  · change weights 1 = 0
    exact right

private def halfTieTrace : List Step := [.reduce 1 0 1, .swap 1, .reduce 1 0 (-1)]

private def checkedCount (steps : List Step) : Option Nat :=
  (LllCompactTrace62.check basis independent steps).map Prod.snd

theorem half_tie_trace_counts_two_visits : checkedCount halfTieTrace = some 2 := by decide +kernel

theorem missing_swap_rejected : checkedCount [.reduce 1 0 1, .reduce 1 0 (-1)] = none := by decide +kernel

theorem extra_inverse_operations_rejected :
    checkedCount (halfTieTrace ++ [.reduce 1 0 1, .reduce 1 0 (-1)]) = none := by decide +kernel

end Cryptopals.LllCompactTraceControls62

#print axioms Cryptopals.LllCompactTrace62.swap_rows_raw
#print axioms Cryptopals.LllCompactTrace62.accepted_raw_count
#print axioms Cryptopals.LllCompactTrace62.source_raw_count
#print axioms Cryptopals.LllCompactTrace62.check_source
#print axioms Cryptopals.LllCompactTrace62.check_iff
#print axioms Cryptopals.LllCompactTrace62.checked_lattice_and_reducedness
#print axioms Cryptopals.LllCompactTraceControls62.half_tie_trace_counts_two_visits
#print axioms Cryptopals.LllCompactTraceControls62.missing_swap_rejected
#print axioms Cryptopals.LllCompactTraceControls62.extra_inverse_operations_rejected
