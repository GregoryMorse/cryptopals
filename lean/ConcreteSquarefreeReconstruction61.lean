import SquarefreeSourceReconstruction
import ConcreteFactoredReconstruction61

set_option autoImplicit false

/-! Published instances of the exact square-free helper loop and its guards. -/
namespace Cryptopals.ConcreteSquarefreeReconstruction61

open ConcreteDuplicateRSA61Inputs DuplicateRSA61FactorTables ConcreteFactoredGroups61
open ConcreteFactoredReconstruction61

theorem source_computed_p_reconstruction :
    SquarefreeSourceReconstruction.solve baseP targetP (p - 1) pFactors = some residueP ∧
      (SquarefreeSourceReconstruction.collect baseP targetP (p - 1) pFactors).2 ≤ 4434 := by
  have computed := SquarefreeSourceReconstruction.full_source_reconstruction baseP targetP
    (p - 1) residueP pFactors (by decide) base_p_exact_order (by decide)
    p_moduli_valid p_factor_table_complete p_moduli_cover (by decide) p_target_power
  exact ⟨computed.1, by simpa only [p_work_bound] using computed.2⟩

theorem source_computed_q_reconstruction :
    SquarefreeSourceReconstruction.solve baseQ targetQ (q - 1) qFactors = some residueQ ∧
      (SquarefreeSourceReconstruction.collect baseQ targetQ (q - 1) qFactors).2 ≤ 3668 := by
  have computed := SquarefreeSourceReconstruction.full_source_reconstruction baseQ targetQ
    (q - 1) residueQ qFactors (by decide) base_q_exact_order (by decide)
    q_moduli_valid q_factor_table_complete q_moduli_cover (by decide) q_target_power
  exact ⟨computed.1, by simpa only [q_work_bound] using computed.2⟩

end Cryptopals.ConcreteSquarefreeReconstruction61
