import RSA61AdmissionScanWork

set_option autoImplicit false
set_option Elab.async false

/-! Counted companion of the source's short-circuiting first-match scans. -/
namespace Cryptopals.RSA61FindWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open RSA61AdmissionCounted
open RSA61AdmissionScanWork

def findCounted {α : Type} (test : α → Bool × Nat) :
    List α → Option α × Nat
  | [] => (none, 0)
  | value :: rest =>
      let checked := test value
      if checked.1 then (some value, checked.2)
      else
        let tail := findCounted test rest
        (tail.1, checked.2 + tail.2)

theorem find_counted_value {α : Type} (test : α → Bool × Nat)
    (values : List α) :
    (findCounted test values).1 =
      values.find? (fun value => (test value).1) := by
  induction values with
  | nil => rfl
  | cons value rest ih =>
      cases h : (test value).1 <;>
        simp [findCounted, List.find?, h, ih]

theorem find_counted_work_le {α : Type} (test : α → Bool × Nat)
    (values : List α) (unit : Nat)
    (bounded : ∀ value ∈ values, (test value).2 ≤ unit) :
    (findCounted test values).2 ≤ values.length * unit := by
  induction values with
  | nil => simp [findCounted]
  | cons value rest ih =>
      have head := bounded value (by simp)
      have tail := ih (fun x inside => bounded x (by simp [inside]))
      cases h : (test value).1 <;> simp [findCounted, h, Nat.add_mul] <;> omega

def pSearchCounted : Option (Nat × Nat) × Nat :=
  findCounted (fun pair => admittedCounted baseP pair 5) (pairScan poolP)

def qSearchCounted : Option (Nat × Nat) × Nat :=
  findCounted (fun pair => admittedCounted baseQ pair 2) (pairScan poolQ)

theorem p_search_value : pSearchCounted.1 = firstP := by
  rw [pSearchCounted, find_counted_value]
  simp only [admitted_counted_value]
  rfl

theorem q_search_value : qSearchCounted.1 = firstQ := by
  rw [qSearchCounted, find_counted_value]
  simp only [admitted_counted_value]
  rfl

theorem p_search_work_le : pSearchCounted.2 ≤ 1001 * 1001 * 10150 := by
  have work := find_counted_work_le
    (fun pair => admittedCounted baseP pair 5) (pairScan poolP) 10150
    (fun pair inside => p_admission_work pair inside)
  have length := (pair_scan_length_le poolP).trans
    (Nat.mul_le_mul (pool_length_le 57500 1001) (pool_length_le 57500 1001))
  change (findCounted (fun pair => admittedCounted baseP pair 5)
    (pairScan poolP)).2 ≤ 1001 * 1001 * 10150
  exact work.trans (Nat.mul_le_mul_right 10150 length)

theorem q_search_work_le : qSearchCounted.2 ≤ 1001 * 1001 * 10150 := by
  have work := find_counted_work_le
    (fun pair => admittedCounted baseQ pair 2) (pairScan poolQ) 10150
    (fun pair inside => q_admission_work pair inside)
  have length := (pair_scan_length_le poolQ).trans
    (Nat.mul_le_mul (pool_length_le 59000 1001) (pool_length_le 59000 1001))
  change (findCounted (fun pair => admittedCounted baseQ pair 2)
    (pairScan poolQ)).2 ≤ 1001 * 1001 * 10150
  exact work.trans (Nat.mul_le_mul_right 10150 length)

theorem both_search_work_le :
    pSearchCounted.2 + qSearchCounted.2 +
      RSA61SieveWork.sieveWork ≤ 20341143296 := by
  have p := p_search_work_le
  have q := q_search_work_le
  have sieve := RSA61SieveWork.all_sieve_work_le
  omega

end Cryptopals.RSA61FindWork
