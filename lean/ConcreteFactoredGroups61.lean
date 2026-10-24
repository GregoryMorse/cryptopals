import FactoredGroupOrder
import DuplicateRSA61FactorTables
import ConcreteDuplicateRSA61Inputs
import Mathlib.Data.ZMod.Units

set_option autoImplicit false
set_option maxRecDepth 100000

/-! Complete exact-order certificates for the four published modular values.
The lists are used as checked factorizations, including their computed LCM. -/
namespace Cryptopals.ConcreteFactoredGroups61

open ConcreteDuplicateRSA61Inputs DuplicateRSA61FactorTables

theorem signature_p_exact_order : orderOf (signature : ZMod p) = p - 1 := by
  apply (FactoredGroupOrder.screen_iff_exact_order (signature : ZMod p) (p - 1) pFactors
    (by decide) p_factor_table_complete p_factor_table_primes).mp
  decide +kernel

theorem signature_q_exact_order : orderOf (signature : ZMod q) = q - 1 := by
  apply (FactoredGroupOrder.screen_iff_exact_order (signature : ZMod q) (q - 1) qFactors
    (by decide) q_factor_table_complete q_factor_table_primes).mp
  decide +kernel

theorem message_p_exact_order : orderOf (message : ZMod p) = p - 1 := by
  apply (FactoredGroupOrder.screen_iff_exact_order (message : ZMod p) (p - 1) pFactors
    (by decide) p_factor_table_complete p_factor_table_primes).mp
  decide +kernel

theorem message_q_exact_order : orderOf (message : ZMod q) = q - 1 := by
  apply (FactoredGroupOrder.screen_iff_exact_order (message : ZMod q) (q - 1) qFactors
    (by decide) q_factor_table_complete q_factor_table_primes).mp
  decide +kernel

def baseP : (ZMod p)ˣ := ZMod.unitOfCoprime signature (by decide)
def baseQ : (ZMod q)ˣ := ZMod.unitOfCoprime signature (by decide)
def targetP : (ZMod p)ˣ := ZMod.unitOfCoprime message (by decide)
def targetQ : (ZMod q)ˣ := ZMod.unitOfCoprime message (by decide)

theorem base_p_exact_order : orderOf baseP = p - 1 := by
  rw [← orderOf_units]
  simpa only [baseP, ZMod.coe_unitOfCoprime] using signature_p_exact_order

theorem base_q_exact_order : orderOf baseQ = q - 1 := by
  rw [← orderOf_units]
  simpa only [baseQ, ZMod.coe_unitOfCoprime] using signature_q_exact_order

theorem p_moduli_valid : ∀ modulus ∈ pFactors, 0 < modulus ∧ modulus ∣ p - 1 := by
  intro modulus member
  refine ⟨(p_factor_table_primes modulus member).pos, ?_⟩
  rw [← p_factor_table_complete]
  exact List.dvd_prod member

theorem q_moduli_valid : ∀ modulus ∈ qFactors, 0 < modulus ∧ modulus ∣ q - 1 := by
  intro modulus member
  refine ⟨(q_factor_table_primes modulus member).pos, ?_⟩
  rw [← q_factor_table_complete]
  exact List.dvd_prod member

theorem p_moduli_cover : pFactors.foldl Nat.lcm 1 = p - 1 := by decide +kernel

theorem q_moduli_cover : qFactors.foldl Nat.lcm 1 = q - 1 := by decide +kernel

end Cryptopals.ConcreteFactoredGroups61
