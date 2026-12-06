import ConcreteRSA61PrimeGuardWork
import ConcreteFactoredGroups61
import RSA61PowerBitWork

set_option autoImplicit false
set_option Elab.async false

/-! The two primitive-root screens in each duplicate-RSA solve execute one
manual modular power for the signature and one for the message at every
factor of both fixed prime predecessors. This counts those calls separately
from the later discrete-log projections. The sum is a conservative charge:
the hosts may short circuit a failing screen, but the fixed screens pass. -/
namespace Cryptopals.ConcreteRSA61PrimitiveGuardWork

open ConcreteDuplicateRSA61Inputs
open ConcreteRSA61BsgsBudget
open ConcreteRSA61PrimeGuardWork
open DuplicateRSA61FactorTables
open EuclideanWorkBound
open RSA61PowerBitWork

def guardWork (base target modulus : Nat) (factors : List Nat) : Nat :=
  (factors.map fun factor =>
    (bitCountedPower base ((modulus - 1) / factor) modulus).2 +
    (bitCountedPower target ((modulus - 1) / factor) modulus).2 +
    2 * divisionCharge (modulus - 1) factor + 2 * 129 + 100).sum

theorem projection_division_price (modulus factor : Nat)
    (modulusBound : modulus < 2 ^ 128)
    (factorBound : factor < 2 ^ 18) :
    divisionCharge (modulus - 1) factor ≤ 21609 := by
  have leftSize : (modulus - 1).size ≤ 128 :=
    Nat.size_le.mpr ((Nat.sub_le modulus 1).trans_lt modulusBound)
  have rightSize : factor.size ≤ 18 := Nat.size_le.mpr factorBound
  unfold divisionCharge
  nlinarith

theorem guard_work_le (base target modulus : Nat) (factors : List Nat)
    (positive : 0 < modulus)
    (baseBound : base < 2 ^ 256)
    (targetBound : target < 2 ^ 256)
    (modulusBound : modulus < 2 ^ 128)
    (factorBound : ∀ factor ∈ factors, factor < 2 ^ 18) :
    guardWork base target modulus factors ≤ factors.length * 256243576 := by
  induction factors with
  | nil => simp [guardWork]
  | cons factor rest ih =>
      have currentFactor : factor < 2 ^ 18 := factorBound factor (by simp)
      have exponentBound : (modulus - 1) / factor < 2 ^ 128 :=
        (Nat.div_le_self _ _).trans_lt
          ((Nat.sub_le modulus 1).trans_lt modulusBound)
      have baseWork := bit_counted_cost_le_128 base
        ((modulus - 1) / factor) modulus positive baseBound
        exponentBound modulusBound
      have targetWork := bit_counted_cost_le_128 target
        ((modulus - 1) / factor) modulus positive targetBound
        exponentBound modulusBound
      have quotientWork := projection_division_price modulus factor
        modulusBound currentFactor
      have tail := ih (fun value member =>
        factorBound value (by simp [member]))
      simp only [guardWork, List.map_cons, List.sum_cons,
        List.length_cons, Nat.succ_mul] at tail ⊢
      omega

theorem fixed_one_solve_guard_work_le :
    guardWork signature message p factorsP +
      guardWork signature message q factorsQ ≤ 4868700000 := by
  have lengths := ConcreteRSA61BsgsBudget.exact_loop_budget
  have guards := ConcreteRSA61PrimeGuardWork.exact_guard_counts
  have pFactorsBound : ∀ factor ∈ factorsP, factor < 2 ^ 18 := by
    intro factor member
    exact guards.2.2.2 factor (List.mem_append.mpr (Or.inl member))
  have qFactorsBound : ∀ factor ∈ factorsQ, factor < 2 ^ 18 := by
    intro factor member
    exact guards.2.2.2 factor (List.mem_append.mpr (Or.inr member))
  have left := guard_work_le signature message p factorsP p_prime.pos
    (by decide) (by decide) (by decide) pFactorsBound
  have right := guard_work_le signature message q factorsQ q_prime.pos
    (by decide) (by decide) (by decide) qFactorsBound
  omega

theorem fixed_two_solve_guard_work_le :
    2 * (guardWork signature message p factorsP +
      guardWork signature message q factorsQ) ≤ 9737400000 := by
  have one := fixed_one_solve_guard_work_le
  omega

theorem fixed_primitive_root_screens :
    FactoredGroupOrder.screen (signature : ZMod p) (p - 1) factorsP = true ∧
    FactoredGroupOrder.screen (message : ZMod p) (p - 1) factorsP = true ∧
    FactoredGroupOrder.screen (signature : ZMod q) (q - 1) factorsQ = true ∧
    FactoredGroupOrder.screen (message : ZMod q) (q - 1) factorsQ = true := by
  obtain ⟨pTable, qTable⟩ := source_factor_tables
  constructor
  · rw [pTable]
    exact (FactoredGroupOrder.screen_iff_exact_order
      (signature : ZMod p) (p - 1) pFactors
      (by decide) p_factor_table_complete p_factor_table_primes).mpr
        ConcreteFactoredGroups61.signature_p_exact_order
  constructor
  · rw [pTable]
    exact (FactoredGroupOrder.screen_iff_exact_order
      (message : ZMod p) (p - 1) pFactors
      (by decide) p_factor_table_complete p_factor_table_primes).mpr
        ConcreteFactoredGroups61.message_p_exact_order
  constructor
  · rw [qTable]
    exact (FactoredGroupOrder.screen_iff_exact_order
      (signature : ZMod q) (q - 1) qFactors
      (by decide) q_factor_table_complete q_factor_table_primes).mpr
        ConcreteFactoredGroups61.signature_q_exact_order
  · rw [qTable]
    exact (FactoredGroupOrder.screen_iff_exact_order
      (message : ZMod q) (q - 1) qFactors
      (by decide) q_factor_table_complete q_factor_table_primes).mpr
        ConcreteFactoredGroups61.message_q_exact_order

end Cryptopals.ConcreteRSA61PrimitiveGuardWork
