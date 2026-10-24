import ConcreteLll62InitialTables
import ConcreteLll62TableBlock000

set_option autoImplicit false

/-! Kernel comparison of the proved closed-form initialization and the first
numerical endpoint. This checks the simple closed form, not a proposed
successful execution of the Gram--Schmidt initializer. -/
namespace Cryptopals.ConcreteLll62InitialCertificate

open LllDecisionTables62 LllTableSegments62

theorem initial_tables :
    equal ConcreteLll62InitialTables.tables ConcreteLll62TableBlock000.input = true := by
  decide +kernel

theorem source_initial :
    project ConcreteLll62ReductionState.initial = ConcreteLll62TableBlock000.input :=
  ConcreteLll62InitialTables.source_projection.trans ((equal_iff _ _).mp initial_tables)

end Cryptopals.ConcreteLll62InitialCertificate
