import GroupPrimePowerLifting
import FactoredPowerReconstruction

set_option autoImplicit false

/-! Computed prime-power residues and the existing manual generalized CRT.
Neither a hidden exponent nor successful local searches are program inputs.
Overlapping factors are permitted when their LCM is the complete period.
-/
namespace Cryptopals.GroupPrimePowerReconstruction

abbrev Factor := Nat × Nat

def moduli (factors : List Factor) : List Nat :=
  factors.map (fun factor => factor.1^factor.2)

def recordsFor (exponent : Nat) (factors : List Factor) : List SubgroupCrt57.Congruence :=
  FactoredPowerReconstruction.recordsFor exponent (moduli factors)

def workBound (factors : List Factor) : Nat :=
  (factors.map (fun factor => factor.2*(2*SquarefreeSourceGroupSearch.ceilingWidth factor.1))).sum

def attemptBound (factors : List Factor) : Nat :=
  (factors.map (fun factor => factor.2*(2*SquarefreeSourceGroupSearch.ceilingWidth factor.1+1))).sum

variable {G : Type*} [CommGroup G] [DecidableEq G]

def collect (base target : G) (period : Nat) : List Factor →
    Option (List SubgroupCrt57.Congruence) × Nat
  | [] => (some [], 0)
  | factor::rest =>
      let first := GroupPrimePowerLifting.localLog base target period factor.1 factor.2
      match first.1 with
      | none => (none, first.2)
      | some residue =>
          let tail := collect base target period rest
          (tail.1.map (fun records => ((residue : Int), factor.1^factor.2)::records),
            first.2+tail.2)

theorem collection_cost_le (base target : G) (period : Nat) (factors : List Factor) :
    (collect base target period factors).2 ≤ attemptBound factors := by
  induction factors with
  | nil => exact Nat.le_refl _
  | cons factor rest ih =>
      have first := GroupPrimePowerLifting.local_log_cost_le base target period factor.1 factor.2
      simp only [attemptBound, List.map_cons, List.sum_cons]
      cases result : (GroupPrimePowerLifting.localLog base target period factor.1 factor.2).1 <;>
        simp only [collect, result]
      · exact first.trans (Nat.le_add_right _ _)
      · exact Nat.add_le_add first ih

theorem complete_collection (base target : G) (period exponent : Nat) (factors : List Factor)
    (periodPositive : 0 < period) (exactOrder : orderOf base = period)
    (valid : ∀ factor ∈ factors, 2 ≤ factor.1 ∧ factor.1^factor.2 ∣ period)
    (targetValue : target = base^exponent) :
    (collect base target period factors).1 = some (recordsFor exponent factors) ∧
      (collect base target period factors).2 ≤ workBound factors := by
  induction factors with
  | nil => exact ⟨rfl, Nat.le_refl _⟩
  | cons factor rest ih =>
      have admitted := valid factor (by simp)
      have first := GroupPrimePowerLifting.local_log_recovers base target period
        factor.1 factor.2 exponent periodPositive admitted.1 exactOrder admitted.2 targetValue
      have tail := ih (fun factor member => valid factor (by simp [member]))
      constructor
      · simp only [collect, first.1, tail.1, Option.map_some, recordsFor, moduli,
          FactoredPowerReconstruction.recordsFor, List.map_cons]
      · simp only [collect, first.1, workBound, List.map_cons, List.sum_cons]
        exact Nat.add_le_add first.2 tail.2

theorem valid_moduli (period : Nat) (factors : List Factor)
    (valid : ∀ factor ∈ factors, 2 ≤ factor.1 ∧ factor.1^factor.2 ∣ period) :
    ∀ modulus ∈ moduli factors, 0 < modulus ∧ modulus ∣ period := by
  intro modulus member
  obtain ⟨factor, included, rfl⟩ := List.mem_map.mp member
  have admitted := valid factor included
  exact ⟨pow_pos (by omega) _, admitted.2⟩

def assemble (base target : G) (period : Nat) (factors : List Factor) :
    Option SubgroupCrt57.State × Nat :=
  let report := collect base target period factors
  (report.1.bind SubgroupCrt57.run, report.2)

theorem assembled_result (base target : G) (period exponent : Nat) (factors : List Factor)
    (periodPositive : 0 < period) (nontrivial : period ≠ 1)
    (exactOrder : orderOf base = period)
    (valid : ∀ factor ∈ factors, 2 ≤ factor.1 ∧ factor.1^factor.2 ∣ period)
    (complete : (moduli factors).foldl Nat.lcm 1 = period)
    (within : exponent < period) (targetValue : target = base^exponent) :
    (assemble base target period factors).1 = some ((exponent : Int), period) ∧
      (assemble base target period factors).2 ≤ workBound factors := by
  have collected := complete_collection base target period exponent factors
    periodPositive exactOrder valid targetValue
  have nonempty : moduli factors ≠ [] := by
    intro empty
    apply nontrivial
    simpa only [empty, List.foldl_nil] using complete.symm
  have reference := FactoredPowerReconstruction.assembled_result base target period
    exponent (moduli factors) periodPositive exactOrder nonempty
    (valid_moduli period factors valid) complete within targetValue
  have referenceCollect := FactoredPowerReconstruction.collect_recovers_records base target
    period exponent (moduli factors) periodPositive exactOrder
    (valid_moduli period factors valid) targetValue
  rw [FactoredPowerReconstruction.assemble, referenceCollect] at reference
  exact ⟨by simpa only [assemble, collected.1, recordsFor] using reference, collected.2⟩

def release (base target : G) (period : Nat) (state : SubgroupCrt57.State) : Option Nat :=
  if state.2 = period then FactoredPowerReconstruction.verify base target period state else none

theorem release_sound (base target : G) (period candidate : Nat) (state : SubgroupCrt57.State)
    (returned : release base target period state = some candidate) :
    candidate < period ∧ base^candidate = target := by
  by_cases same : state.2 = period
  · have verified : FactoredPowerReconstruction.verify base target period state = some candidate := by
      simpa only [release, same, ite_true] using returned
    exact FactoredPowerReconstruction.verification_sound base target period candidate state verified
  · simp only [release, same, ite_false] at returned
    cases returned

theorem release_exact (base target : G) (period exponent : Nat)
    (within : exponent < period) (targetValue : target = base^exponent) :
    release base target period ((exponent : Int), period) = some exponent := by
  simpa only [release, ite_true] using
    FactoredPowerReconstruction.verification_accepts_exact base target period exponent within targetValue

def solve (base target : G) (period : Nat) (factors : List Factor) : Option Nat × Nat :=
  if period = 1 then
    if target = 1 then (some 0, 0) else (none, 0)
  else if 0 < period ∧ (moduli factors).foldl Nat.lcm 1 = period then
    let report := assemble base target period factors
    (report.1.bind (release base target period), report.2)
  else (none, 0)

theorem solve_sound (base target : G) (period candidate : Nat) (factors : List Factor)
    (returned : (solve base target period factors).1 = some candidate) :
    candidate < period ∧ base^candidate = target := by
  by_cases trivial : period = 1
  · by_cases targetOne : target = 1
    · have zero : 0 = candidate := by
        simpa only [solve, trivial, targetOne, ite_true, Option.some.injEq] using returned
      subst candidate
      exact ⟨by omega, by simp only [pow_zero, targetOne]⟩
    · simp only [solve, trivial, targetOne, ite_true, ite_false] at returned
      cases returned
  · by_cases admitted : 0 < period ∧ (moduli factors).foldl Nat.lcm 1 = period
    · have boundResult : (assemble base target period factors).1.bind
          (release base target period) = some candidate := by
        simpa only [solve, trivial, admitted, and_self, ite_true, ite_false] using returned
      obtain ⟨state, _, released⟩ := Option.bind_eq_some_iff.mp boundResult
      exact release_sound base target period candidate state released
    · simp only [solve, trivial, admitted, ite_false] at returned
      cases returned

theorem complete_reconstruction (base target : G) (period exponent : Nat) (factors : List Factor)
    (periodPositive : 0 < period) (exactOrder : orderOf base = period)
    (valid : ∀ factor ∈ factors, 2 ≤ factor.1 ∧ factor.1^factor.2 ∣ period)
    (complete : (moduli factors).foldl Nat.lcm 1 = period)
    (within : exponent < period) (targetValue : target = base^exponent) :
    (solve base target period factors).1 = some exponent ∧
      (solve base target period factors).2 ≤ workBound factors := by
  by_cases trivial : period = 1
  · have zero : exponent = 0 := by omega
    subst exponent
    simp only [pow_zero] at targetValue
    simp only [solve, trivial, targetValue, ite_true]
    exact ⟨True.intro, Nat.zero_le _⟩
  · have assembled := assembled_result base target period exponent factors
      periodPositive trivial exactOrder valid complete within targetValue
    have released := release_exact base target period exponent within targetValue
    simp only [solve, trivial, ite_false, periodPositive, complete, and_self, ite_true,
      assembled.1, Option.bind_some, released]
    exact ⟨True.intro, assembled.2⟩

theorem solve_cost_le (base target : G) (period : Nat) (factors : List Factor) :
    (solve base target period factors).2 ≤ attemptBound factors := by
  have bound := collection_cost_le base target period factors
  unfold solve
  split_ifs <;> first | exact Nat.zero_le _ | exact bound

end Cryptopals.GroupPrimePowerReconstruction
