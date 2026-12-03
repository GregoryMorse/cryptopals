import RSA61ScanProductBitWork

set_option autoImplicit false
set_option Elab.async false

/-! Declared bit-position envelope for the arithmetic and Boolean
administration omitted by the modular-power/trial/product companions.
The three lower-factor quotient families and final message reduction are
priced explicitly. The remaining linear-size term covers width tests,
membership comparisons, guards and bounded list operations. -/
namespace Cryptopals.RSA61AdmissionAdminBitWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open EuclideanWorkBound
open ConcreteDuplicateRSA61Inputs (message)
open RSA61ScanProductBitWork

def adminPrice (base : List Nat) (pair : Nat × Nat) : Nat :=
  let factors := factorList base pair
  let n := candidate base pair
  3 * (factors.map (fun factor => divisionCharge (n - 1) factor)).sum +
    divisionCharge message n +
    (32 + 10 * factors.length + 2 * base.length) * (n.size + 1) +
    10000

theorem lower_quotient_price (n factor : Nat)
    (width : n < 2 ^ 128) (factorBound : factor < 60001) :
    divisionCharge (n - 1) factor ≤ 21025 := by
  have subBound : n - 1 < 2 ^ 128 :=
    (Nat.sub_le n 1).trans_lt width
  have leftSize : (n - 1).size ≤ 128 := Nat.size_le.mpr subBound
  have factorWidth : factor < 2 ^ 16 := by omega
  have rightSize : factor.size ≤ 16 := Nat.size_le.mpr factorWidth
  unfold divisionCharge
  nlinarith

theorem admin_price_le (base : List Nat) (pair : Nat × Nat)
    (width : candidate base pair < 2 ^ 128)
    (factorLength : (factorList base pair).length = 9)
    (baseLength : base.length = 6)
    (factorBound : ∀ factor ∈ factorList base pair, factor < 60001) :
    adminPrice base pair ≤ 744000 := by
  let n := candidate base pair
  let factors := factorList base pair
  have quotientBound : ∀ factor ∈ factors,
      divisionCharge (n - 1) factor ≤ 21025 :=
    fun factor inside => lower_quotient_price n factor width
      (factorBound factor inside)
  have allQuotients := sum_price_le factors
    (fun factor => divisionCharge (n - 1) factor) 21025 quotientBound
  have messageWidth : message < 2 ^ 256 := by decide
  have messagePrice := RSA61PowerBitWork.division_price_le_256_128
    message n messageWidth width
  have nSize : n.size ≤ 128 := Nat.size_le.mpr width
  have length : factors.length = 9 := factorLength
  rw [length] at allQuotients
  dsimp only [n, factors] at allQuotients messagePrice nSize
  unfold adminPrice
  dsimp only
  rw [factorLength, baseLength]
  omega

theorem p_admin_price_le (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolP) :
    adminPrice baseP pair ≤ 744000 := by
  apply admin_price_le baseP pair
  · exact RSA61CandidateWidth.p_scan_candidate_lt pair inside
  · exact RSA61AdmissionScanWork.factor_length_p pair
  · rw [baseP_value]; decide
  · exact RSA61AdmissionScanWork.factors_p_bounded pair inside

theorem q_admin_price_le (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolQ) :
    adminPrice baseQ pair ≤ 744000 := by
  apply admin_price_le baseQ pair
  · exact RSA61CandidateWidth.q_scan_candidate_lt pair inside
  · exact RSA61AdmissionScanWork.factor_length_q pair
  · rw [baseQ_value]; decide
  · exact RSA61AdmissionScanWork.factors_q_bounded pair inside

end Cryptopals.RSA61AdmissionAdminBitWork
