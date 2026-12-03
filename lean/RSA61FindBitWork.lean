import RSA61AdmissionBitWork
import RSA61FindWork
import RSA61AdmissionScanWork

set_option autoImplicit false
set_option Elab.async false

/-! Whole first-match source scans with bit-priced power tests and
trial divisions. This still excludes candidate/list construction,
Boolean administration, and the post-selection arithmetic. -/
namespace Cryptopals.RSA61FindBitWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open RSA61AdmissionScanWork
open RSA61AdmissionBitWork
open RSA61FindWork

def pSearchBits : Option (Nat × Nat) × Nat :=
  findCounted (fun pair => admittedBits baseP pair 5) (pairScan poolP)

def qSearchBits : Option (Nat × Nat) × Nat :=
  findCounted (fun pair => admittedBits baseQ pair 2) (pairScan poolQ)

theorem p_search_bits_value : pSearchBits.1 = firstP := by
  rw [pSearchBits, find_counted_value]
  simp only [admitted_bits_value]
  rfl

theorem q_search_bits_value : qSearchBits.1 = firstQ := by
  rw [qSearchBits, find_counted_value]
  simp only [admitted_bits_value]
  rfl

theorem p_admission_bits_le (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolP) :
    (admittedBits baseP pair 5).2 ≤ 3973535400 := by
  exact admitted_bits_work_le baseP pair 5
    (RSA61CandidateWidth.p_scan_candidate_lt pair inside)
    (factor_length_p pair) (factors_p_bounded pair inside) (by norm_num)

theorem q_admission_bits_le (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolQ) :
    (admittedBits baseQ pair 2).2 ≤ 3973535400 := by
  exact admitted_bits_work_le baseQ pair 2
    (RSA61CandidateWidth.q_scan_candidate_lt pair inside)
    (factor_length_q pair) (factors_q_bounded pair inside) (by norm_num)

theorem p_search_bits_le :
    pSearchBits.2 ≤ 1001 * 1001 * 3973535400 := by
  have work := find_counted_work_le
    (fun pair => admittedBits baseP pair 5) (pairScan poolP) 3973535400
    (fun pair inside => p_admission_bits_le pair inside)
  have length := (pair_scan_length_le poolP).trans
    (Nat.mul_le_mul (pool_length_le 57500 1001) (pool_length_le 57500 1001))
  change (findCounted (fun pair => admittedBits baseP pair 5)
    (pairScan poolP)).2 ≤ 1001 * 1001 * 3973535400
  exact work.trans (Nat.mul_le_mul_right 3973535400 length)

theorem q_search_bits_le :
    qSearchBits.2 ≤ 1001 * 1001 * 3973535400 := by
  have work := find_counted_work_le
    (fun pair => admittedBits baseQ pair 2) (pairScan poolQ) 3973535400
    (fun pair inside => q_admission_bits_le pair inside)
  have length := (pair_scan_length_le poolQ).trans
    (Nat.mul_le_mul (pool_length_le 59000 1001) (pool_length_le 59000 1001))
  change (findCounted (fun pair => admittedBits baseQ pair 2)
    (pairScan poolQ)).2 ≤ 1001 * 1001 * 3973535400
  exact work.trans (Nat.mul_le_mul_right 3973535400 length)

def sieveBitWork : Nat := RSA61SieveWork.sieveWork * 1100

theorem sieve_bit_work_le : sieveBitWork ≤ 575295600 := by
  have source := RSA61SieveWork.all_sieve_work_le
  unfold sieveBitWork
  exact (Nat.mul_le_mul_right 1100 source).trans (by norm_num)

theorem both_scan_bit_work_le :
    pSearchBits.2 + qSearchBits.2 + sieveBitWork ≤
      7962973463966400 := by
  have p := p_search_bits_le
  have q := q_search_bits_le
  have sieve := sieve_bit_work_le
  omega

end Cryptopals.RSA61FindBitWork
