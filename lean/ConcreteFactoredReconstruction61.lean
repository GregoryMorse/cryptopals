import ConcreteFactoredGroups61
import ConcreteDuplicateRSA61P
import ConcreteDuplicateRSA61Q
import FactoredPowerReconstruction

set_option autoImplicit false

/-! The two published finite-field exponent computations follow from the
computed projection/CRT program. No successful search is assumed. -/
namespace Cryptopals.ConcreteFactoredReconstruction61

open ConcreteDuplicateRSA61Inputs DuplicateRSA61FactorTables ConcreteFactoredGroups61

theorem p_target_power : targetP = baseP ^ residueP := by
  apply Units.ext
  simpa only [targetP, baseP, Units.val_pow_eq_pow_val, ZMod.coe_unitOfCoprime]
    using ConcreteDuplicateRSA61P.signature_local_log.symm

theorem q_target_power : targetQ = baseQ ^ residueQ := by
  apply Units.ext
  simpa only [targetQ, baseQ, Units.val_pow_eq_pow_val, ZMod.coe_unitOfCoprime]
    using ConcreteDuplicateRSA61Q.signature_local_log.symm

theorem p_work_bound : FactoredPowerReconstruction.workBound pFactors = 4434 := by decide +kernel

theorem q_work_bound : FactoredPowerReconstruction.workBound qFactors = 3668 := by decide +kernel

theorem computed_p_reconstruction :
    FactoredPowerReconstruction.solve baseP targetP (p - 1) pFactors = some residueP ∧
      (FactoredPowerReconstruction.collect baseP targetP (p - 1) pFactors).2 ≤ 4434 := by
  have computed := FactoredPowerReconstruction.full_reconstruction baseP targetP
    (p - 1) residueP pFactors (by decide) base_p_exact_order (by decide)
    p_moduli_valid p_moduli_cover (by decide) p_target_power
  exact ⟨computed.1, by simpa only [p_work_bound] using computed.2⟩

theorem computed_q_reconstruction :
    FactoredPowerReconstruction.solve baseQ targetQ (q - 1) qFactors = some residueQ ∧
      (FactoredPowerReconstruction.collect baseQ targetQ (q - 1) qFactors).2 ≤ 3668 := by
  have computed := FactoredPowerReconstruction.full_reconstruction baseQ targetQ
    (q - 1) residueQ qFactors (by decide) base_q_exact_order (by decide)
    q_moduli_valid q_moduli_cover (by decide) q_target_power
  exact ⟨computed.1, by simpa only [q_work_bound] using computed.2⟩

end Cryptopals.ConcreteFactoredReconstruction61
