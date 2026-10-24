import SquarefreeSourceGroupSearch
import FactoredPowerReconstruction

set_option autoImplicit false

/-! The square-free numerical helper's mathematical program: computed
projections, ceiling-width searches, manual CRT, product/period guards,
and final power verification. -/
namespace Cryptopals.SquarefreeSourceReconstruction

variable {G : Type*} [CommGroup G] [DecidableEq G]

def localSearch (base target : G) (period modulus : Nat) : Option Nat × Nat :=
  if 0 < modulus then
    SquarefreeSourceGroupSearch.search (base ^ (period / modulus))
      (target ^ (period / modulus)) modulus
  else (none, 0)

theorem local_reconstruction (base target : G) (period modulus exponent : Nat)
    (periodPositive : 0 < period) (positive : 0 < modulus)
    (exactOrder : orderOf base = period) (divides : modulus ∣ period)
    (targetValue : target = base ^ exponent) :
    (localSearch base target period modulus).1 = some (exponent % modulus) ∧
      (localSearch base target period modulus).2 ≤ 2 * (Nat.sqrt (modulus - 1) + 1) := by
  have projectedOrder := FactoredGroupOrder.projected_order base period modulus
    periodPositive exactOrder divides
  have projectedTarget : target ^ (period / modulus) =
      (base ^ (period / modulus)) ^ (exponent % modulus) := by
    rw [targetValue, pow_right_comm]
    have periodic := pow_mod_orderOf (base ^ (period / modulus)) exponent
    rw [projectedOrder] at periodic
    exact periodic.symm
  have recovered := SquarefreeSourceGroupSearch.search_recovers_with_cost _ _ modulus
    (exponent % modulus) positive projectedOrder (Nat.mod_lt exponent positive) projectedTarget
  rw [localSearch, ite_eq_left positive]
  exact ⟨recovered.1, by simpa only [SquarefreeSourceGroupSearch.ceiling_width_eq modulus positive]
    using recovered.2⟩

def collect (base target : G) (period : Nat) :
    List Nat → Option (List SubgroupCrt57.Congruence) × Nat
  | [] => (some [], 0)
  | modulus :: rest =>
      let first := localSearch base target period modulus
      match first.1 with
      | none => (none, first.2)
      | some residue =>
          let tail := collect base target period rest
          (tail.1.map (fun records => ((residue : Int), modulus) :: records), first.2 + tail.2)

theorem complete_collection (base target : G) (period exponent : Nat) (moduli : List Nat)
    (periodPositive : 0 < period) (exactOrder : orderOf base = period)
    (valid : ∀ modulus ∈ moduli, 0 < modulus ∧ modulus ∣ period)
    (targetValue : target = base ^ exponent) :
    (collect base target period moduli).1 = some (FactoredPowerReconstruction.recordsFor exponent moduli) ∧
      (collect base target period moduli).2 ≤ FactoredPowerReconstruction.workBound moduli := by
  induction moduli with
  | nil => exact ⟨rfl, Nat.le_refl _⟩
  | cons modulus rest ih =>
      have admissible := valid modulus (by simp)
      have first := local_reconstruction base target period modulus exponent periodPositive
        admissible.1 exactOrder admissible.2 targetValue
      have tail := ih (fun value member => valid value (by simp [member]))
      constructor
      · simp only [collect, first.1, tail.1, Option.map_some,
          FactoredPowerReconstruction.recordsFor, List.map_cons]
      · simp only [collect, first.1, FactoredPowerReconstruction.workBound, List.map_cons, List.sum_cons]
        exact Nat.add_le_add first.2 tail.2

def solve (base target : G) (period : Nat) (moduli : List Nat) : Option Nat :=
  if moduli.prod = period then do
    let state ← (collect base target period moduli).1.bind SubgroupCrt57.run
    if state.2 = period then FactoredPowerReconstruction.verify base target period state else none
  else none

theorem rejects_incomplete_product (base target : G) (period : Nat) (moduli : List Nat)
    (incomplete : moduli.prod ≠ period) : solve base target period moduli = none := by
  simp only [solve, ite_eq_right incomplete]

theorem full_source_reconstruction (base target : G) (period exponent : Nat) (moduli : List Nat)
    (periodPositive : 0 < period) (exactOrder : orderOf base = period)
    (nonempty : moduli ≠ []) (valid : ∀ modulus ∈ moduli, 0 < modulus ∧ modulus ∣ period)
    (product : moduli.prod = period) (complete : moduli.foldl Nat.lcm 1 = period)
    (within : exponent < period) (targetValue : target = base ^ exponent) :
    solve base target period moduli = some exponent ∧
      (collect base target period moduli).2 ≤ FactoredPowerReconstruction.workBound moduli := by
  have source := complete_collection base target period exponent moduli periodPositive exactOrder valid targetValue
  have coreRecords := FactoredPowerReconstruction.collect_recovers_records base target period exponent moduli
    periodPositive exactOrder valid targetValue
  have assembled := FactoredPowerReconstruction.assembled_result base target period exponent moduli
    periodPositive exactOrder nonempty valid complete within targetValue
  rw [FactoredPowerReconstruction.assemble, coreRecords] at assembled
  have sourceAssembled : (collect base target period moduli).1.bind SubgroupCrt57.run =
      some ((exponent : Int), period) := by
    rw [source.1]
    exact assembled
  refine ⟨?_, source.2⟩
  rw [solve, ite_eq_left product, sourceAssembled]
  change (if period = period then
    FactoredPowerReconstruction.verify base target period ((exponent : Int), period) else none) = some exponent
  rw [ite_eq_left rfl]
  exact FactoredPowerReconstruction.verification_accepts_exact base target period exponent within targetValue

theorem returned_power_is_exact (base target : G) (period candidate : Nat) (moduli : List Nat)
    (returned : solve base target period moduli = some candidate) :
    candidate < period ∧ base ^ candidate = target := by
  unfold solve at returned
  split_ifs at returned with complete
  cases assembled : (collect base target period moduli).1.bind SubgroupCrt57.run with
  | none =>
      rw [assembled] at returned
      change none = some candidate at returned
      cases returned
  | some state =>
      rw [assembled] at returned
      change (if state.2 = period then FactoredPowerReconstruction.verify base target period state
        else none) = some candidate at returned
      split_ifs at returned with periodEq
      exact FactoredPowerReconstruction.verification_sound base target period candidate state returned

end Cryptopals.SquarefreeSourceReconstruction
