import PolynomialSquareFreeRootTrace63
import StableMultiplicitySort63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialSquareFreeOrderBridge63

open SquareFreeSource63 PolynomialSquareFreeSourceBridge63
open PolynomialSquareFreeTraceBridge63 PolynomialSquareFreeRootTrace63

/-- The source route's stable multiplicity sorts change only layer order. -/
theorem unsorted_perm_run (input : Input) :
    (unsortedRun input).Perm (run input).entries := by
  rw [unsortedRun, run]
  simp only [remaining_check, dite_true]
  by_cases unit : remaining input = [1]
  · simpa only [unit, dite_true, ite_true] using
      (StableMultiplicitySort63.sort_perm (extraction input).entries).symm
  · have deeper := unsorted_perm_run (rootInput input)
    have doubled :
        (double (unsortedRun (rootInput input))).Perm
          (double (run (rootInput input)).entries) := by
      simpa only [double] using
        deeper.map (fun entry => (entry.1, 2 * entry.2))
    have appended := doubled.append_left (extraction input).entries
    have sorted := StableMultiplicitySort63.sort_perm
      ((extraction input).entries ++ double (run (rootInput input)).entries)
    simpa only [unit, dite_false, ite_false] using
      appended.trans sorted.symm
  termination_by input.value.length
  decreasing_by exact root_strict input unit

theorem checked_layers_perm_source (input : Input) :
    (tracedRunWithRoot input).1.entries.Perm (run input).entries := by
  rw [(root_trace_projections input).1,
    (traced_run_projections input).1]
  exact unsorted_perm_run input

end Cryptopals.PolynomialSquareFreeOrderBridge63
