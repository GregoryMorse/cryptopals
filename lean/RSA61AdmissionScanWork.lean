import RSA61AdmissionCounted
import RSA61CandidateWidth

set_option autoImplicit false
set_option Elab.async false

/-! Uniform admission charge over both complete source scan bands. -/
namespace Cryptopals.RSA61AdmissionScanWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61SelectedGcd
open RSA61AdmissionCounted
open RSA61CandidateWidth

theorem factor_length_p (pair : Nat × Nat) :
    (factorList baseP pair).length = 9 := by
  simp [factorList, baseP_value]

theorem factor_length_q (pair : Nat × Nat) :
    (factorList baseQ pair).length = 9 := by
  simp [factorList, baseQ_value]

theorem factors_p_bounded (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolP) :
    ∀ factor ∈ factorList baseP pair, factor < 60001 := by
  obtain ⟨_, firstUpper, _, secondUpper⟩ :=
    pair_scan_ranges 57500 1001 pair inside
  intro factor member
  simp [factorList, baseP_value] at member
  omega

theorem factors_q_bounded (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolQ) :
    ∀ factor ∈ factorList baseQ pair, factor < 60001 := by
  obtain ⟨_, firstUpper, _, secondUpper⟩ :=
    pair_scan_ranges 59000 1001 pair inside
  intro factor member
  simp [factorList, baseQ_value] at member
  omega

theorem p_admission_work (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolP) :
    (admittedCounted baseP pair 5).2 ≤ 10150 := by
  exact admitted_counted_work_le baseP pair 5
    (p_scan_candidate_lt pair inside)
    (factor_length_p pair) (factors_p_bounded pair inside)

theorem q_admission_work (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolQ) :
    (admittedCounted baseQ pair 2).2 ≤ 10150 := by
  exact admitted_counted_work_le baseQ pair 2
    (q_scan_candidate_lt pair inside)
    (factor_length_q pair) (factors_q_bounded pair inside)

end Cryptopals.RSA61AdmissionScanWork
