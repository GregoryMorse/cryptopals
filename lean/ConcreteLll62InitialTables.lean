import LllScaledBasisTables62
import ConcreteLll62ReductionState

set_option autoImplicit false

/-! Identify the published source initializer with the proved closed-form
diagonal decomposition. No numerical expansion of the full Gram--Schmidt
fold and no supplied successful initialization are premises. -/
namespace Cryptopals.ConcreteLll62InitialTables

open LllDecisionTables62 LllScaledBasisTables62 LllStateInitialization62
open ConcreteLll62ReductionState ConcreteBiasedECDSA62

def tables : Tables 22 := project (reference 20 q scale t u)

theorem input_layout : basis = matrix 20 q scale t u := rfl

theorem source_projection : project initial = tables := by
  change project (initialState basis) = project (reference 20 q scale t u)
  rw [input_layout]
  exact source_tables 20 q scale t u (by decide +kernel) (by decide +kernel)

end Cryptopals.ConcreteLll62InitialTables
