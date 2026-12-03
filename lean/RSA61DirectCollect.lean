import RSA61DirectLocalLog

set_option autoImplicit false
set_option Elab.async false

/-! Compose the manual finite projected-log scans across a complete
factor list. It returns the same canonical residue records as the
existing table-based route under exact-order hypotheses. -/
namespace Cryptopals.RSA61DirectCollect

open RSA61DirectLocalLog
open FactoredPowerReconstruction

variable {G : Type*} [CommGroup G] [DecidableEq G]

def collect (base target : G) (period : Nat) :
    List Nat → Option (List SubgroupCrt57.Congruence) × Nat
  | [] => (some [], 0)
  | factor :: rest =>
      let first := directLocalCounted base target period factor
      match first.1 with
      | none => (none, first.2)
      | some residue =>
          let tail := collect base target period rest
          (tail.1.map (fun records => ((residue : Int), factor) :: records),
            first.2 + tail.2)

theorem collect_records (base target : G) (period exponent : Nat)
    (factors : List Nat) (periodPositive : 0 < period)
    (exactOrder : orderOf base = period)
    (valid : ∀ factor ∈ factors, 0 < factor ∧ factor ∣ period)
    (targetValue : target = base ^ exponent) :
    (collect base target period factors).1 =
      some (recordsFor exponent factors) := by
  induction factors with
  | nil => rfl
  | cons factor rest ih =>
      have admissible := valid factor (by simp)
      have first := direct_local_recovers base target period factor exponent
        periodPositive admissible.1 exactOrder admissible.2 targetValue
      have firstCounted := direct_counted_value base target period factor
      rw [first] at firstCounted
      have tail := ih (fun value member => valid value (by simp [member]))
      simp only [collect, firstCounted, tail, Option.map_some,
        recordsFor, List.map_cons]

def workBound (factors : List Nat) : Nat := factors.sum

theorem collect_work_le (base target : G) (period : Nat) (factors : List Nat) :
    (collect base target period factors).2 ≤ workBound factors := by
  induction factors with
  | nil => simp [collect, workBound]
  | cons factor rest ih =>
      have first := direct_counted_work_le base target period factor
      simp only [workBound, List.sum_cons]
      cases firstValue : (directLocalCounted base target period factor).1 <;>
        simp only [collect, firstValue]
      · exact first.trans (Nat.le_add_right _ _)
      · exact Nat.add_le_add first ih


/-- Both the manual direct scan and the faster baby/giant table route
compute the same complete residue record list on the admitted domain. -/
theorem collect_matches_table (base target : G) (period exponent : Nat)
    (factors : List Nat) (periodPositive : 0 < period)
    (exactOrder : orderOf base = period)
    (valid : ∀ factor ∈ factors, 0 < factor ∧ factor ∣ period)
    (targetValue : target = base ^ exponent) :
    (collect base target period factors).1 =
      (FactoredPowerReconstruction.collect base target period factors).1 := by
  rw [collect_records base target period exponent factors periodPositive
    exactOrder valid targetValue]
  rw [FactoredPowerReconstruction.collect_recovers_records base target
    period exponent factors periodPositive exactOrder valid targetValue]

def assemble (base target : G) (period : Nat) (factors : List Nat) :
    Option SubgroupCrt57.State :=
  (collect base target period factors).1.bind SubgroupCrt57.run

theorem assemble_matches_table (base target : G) (period exponent : Nat)
    (factors : List Nat) (periodPositive : 0 < period)
    (exactOrder : orderOf base = period)
    (valid : ∀ factor ∈ factors, 0 < factor ∧ factor ∣ period)
    (targetValue : target = base ^ exponent) :
    assemble base target period factors =
      FactoredPowerReconstruction.assemble base target period factors := by
  unfold assemble FactoredPowerReconstruction.assemble
  rw [collect_matches_table base target period exponent factors
    periodPositive exactOrder valid targetValue]

end Cryptopals.RSA61DirectCollect
