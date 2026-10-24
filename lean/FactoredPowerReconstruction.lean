import FactoredGroupOrder
import SubgroupCrt57

set_option autoImplicit false

/-! Reconstruct a bounded power exponent from computed projected group
searches and the manual generalized CRT fold. The projection moduli need
not be prime or pairwise coprime: their LCM must cover the full period. -/
namespace Cryptopals.FactoredPowerReconstruction

variable {G : Type*} [CommGroup G] [DecidableEq G]

def localSearch (base target : G) (period modulus : Nat) : Option Nat × Nat :=
  if 0 < modulus then
    BoundedSearchBudget.boundedLogCounted (base ^ (period / modulus))
      (target ^ (period / modulus)) (modulus - 1)
  else (none, 0)

theorem local_search_recovers (base target : G) (period modulus exponent : Nat)
    (periodPositive : 0 < period) (positive : 0 < modulus)
    (exactOrder : orderOf base = period) (divides : modulus ∣ period)
    (targetValue : target = base ^ exponent) :
    (localSearch base target period modulus).1 = some (exponent % modulus) := by
  have projectedOrder := FactoredGroupOrder.projected_order base period modulus
    periodPositive exactOrder divides
  have projectedTarget : target ^ (period / modulus) =
      (base ^ (period / modulus)) ^ (exponent % modulus) := by
    rw [targetValue, pow_right_comm]
    have periodic := pow_mod_orderOf (base ^ (period / modulus)) exponent
    rw [projectedOrder] at periodic
    exact periodic.symm
  rw [localSearch, ite_eq_left positive]
  exact (BoundedSearchBudget.counted_search_recovers _ _ (exponent % modulus) (modulus - 1)
    (by have := Nat.mod_lt exponent positive; omega) projectedTarget
    (by rw [projectedOrder]; omega)).1

theorem local_search_cost_le (base target : G) (period modulus : Nat) :
    (localSearch base target period modulus).2 ≤ 2 * (Nat.sqrt (modulus - 1) + 1) := by
  by_cases positive : 0 < modulus
  · rw [localSearch, ite_eq_left positive]
    exact BoundedSearchBudget.counted_search_cost_le _ _ _
  · simp only [localSearch, ite_eq_right positive]
    omega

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

def recordsFor (exponent : Nat) (moduli : List Nat) : List SubgroupCrt57.Congruence :=
  moduli.map (fun modulus => ((exponent % modulus : Nat), modulus))

theorem collect_recovers_records (base target : G) (period exponent : Nat) (moduli : List Nat)
    (periodPositive : 0 < period) (exactOrder : orderOf base = period)
    (valid : ∀ modulus ∈ moduli, 0 < modulus ∧ modulus ∣ period)
    (targetValue : target = base ^ exponent) :
    (collect base target period moduli).1 = some (recordsFor exponent moduli) := by
  induction moduli with
  | nil => rfl
  | cons modulus rest ih =>
      have admissible := valid modulus (by simp)
      have first := local_search_recovers base target period modulus exponent periodPositive
        admissible.1 exactOrder admissible.2 targetValue
      have tail := ih (fun value member => valid value (by simp [member]))
      simp only [collect, first, tail, Option.map_some, recordsFor, List.map_cons]

def workBound (moduli : List Nat) : Nat :=
  (moduli.map (fun modulus => 2 * (Nat.sqrt (modulus - 1) + 1))).sum

theorem collection_cost_le (base target : G) (period : Nat) (moduli : List Nat) :
    (collect base target period moduli).2 ≤ workBound moduli := by
  induction moduli with
  | nil => exact Nat.le_refl _
  | cons modulus rest ih =>
      have localCost := local_search_cost_le base target period modulus
      simp only [workBound, List.map_cons, List.sum_cons]
      cases first : (localSearch base target period modulus).1 <;>
        simp only [collect, first]
      · exact localCost.trans (Nat.le_add_right _ _)
      · exact Nat.add_le_add localCost ih

theorem record_consistency (exponent : Nat) (moduli : List Nat)
    (positive : ∀ modulus ∈ moduli, 0 < modulus) :
    SubgroupCrt57.Consistent (exponent : Int) (recordsFor exponent moduli) := by
  intro record member
  obtain ⟨modulus, included, same⟩ := List.mem_map.mp member
  subst record
  refine ⟨positive modulus included, ?_⟩
  simp only [Int.ModEq, ← Int.natCast_emod, Nat.mod_mod]

def assemble (base target : G) (period : Nat) (moduli : List Nat) : Option SubgroupCrt57.State :=
  (collect base target period moduli).1.bind SubgroupCrt57.run

theorem assembled_result (base target : G) (period exponent : Nat) (moduli : List Nat)
    (periodPositive : 0 < period) (exactOrder : orderOf base = period)
    (nonempty : moduli ≠ []) (valid : ∀ modulus ∈ moduli, 0 < modulus ∧ modulus ∣ period)
    (complete : moduli.foldl Nat.lcm 1 = period) (within : exponent < period)
    (targetValue : target = base ^ exponent) :
    assemble base target period moduli = some ((exponent : Int), period) := by
  have records := collect_recovers_records base target period exponent moduli
    periodPositive exactOrder valid targetValue
  rw [assemble, records]
  change SubgroupCrt57.run (recordsFor exponent moduli) = some ((exponent : Int), period)
  have recordsNonempty : recordsFor exponent moduli ≠ [] := by
    intro empty
    apply nonempty
    have lengths : moduli.length = 0 := by
      simpa only [recordsFor, List.length_map, List.length_nil] using congrArg List.length empty
    exact List.eq_nil_of_length_eq_zero lengths
  have computed := SubgroupCrt57.run_recovers_actual (exponent : Int)
    (recordsFor exponent moduli) recordsNonempty
    (record_consistency exponent moduli (fun value member => (valid value member).1))
  have combinedPeriod : SubgroupCrt57.periodFrom (recordsFor exponent moduli) 1 = period := by
    rw [recordsFor, SubgroupCrt57.period_of_mapped_records, complete]
  have integerBound : (exponent : Int) < (period : Int) := by exact_mod_cast within
  simpa only [combinedPeriod, Int.emod_eq_of_lt (Int.natCast_nonneg exponent) integerBound] using computed

def verify (base target : G) (period : Nat) (state : SubgroupCrt57.State) : Option Nat :=
  if 0 ≤ state.1 ∧ state.1 < (period : Int) ∧ base ^ state.1.toNat = target then
    some state.1.toNat
  else none

theorem verification_sound (base target : G) (period candidate : Nat) (state : SubgroupCrt57.State)
    (returned : verify base target period state = some candidate) :
    candidate < period ∧ base ^ candidate = target := by
  unfold verify at returned
  split_ifs at returned with accepted
  · cases returned
    exact ⟨by omega, accepted.2.2⟩

theorem verification_accepts_exact (base target : G) (period exponent : Nat)
    (within : exponent < period) (targetValue : target = base ^ exponent) :
    verify base target period ((exponent : Int), period) = some exponent := by
  have integerBound : (exponent : Int) < (period : Int) := by exact_mod_cast within
  simp only [verify, Int.toNat_natCast, Int.natCast_nonneg, integerBound, targetValue,
    and_self, ite_true]

def solve (base target : G) (period : Nat) (moduli : List Nat) : Option Nat := do
  let state ← assemble base target period moduli
  verify base target period state

theorem full_reconstruction (base target : G) (period exponent : Nat) (moduli : List Nat)
    (periodPositive : 0 < period) (exactOrder : orderOf base = period)
    (nonempty : moduli ≠ []) (valid : ∀ modulus ∈ moduli, 0 < modulus ∧ modulus ∣ period)
    (complete : moduli.foldl Nat.lcm 1 = period) (within : exponent < period)
    (targetValue : target = base ^ exponent) :
    solve base target period moduli = some exponent ∧
      (collect base target period moduli).2 ≤ workBound moduli := by
  refine ⟨?_, collection_cost_le base target period moduli⟩
  rw [solve, assembled_result base target period exponent moduli periodPositive exactOrder
    nonempty valid complete within targetValue]
  exact verification_accepts_exact base target period exponent within targetValue

end Cryptopals.FactoredPowerReconstruction
