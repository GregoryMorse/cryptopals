import RSA61AdmissionScanWork
import Mathlib.Data.Nat.Size

set_option autoImplicit false
set_option Elab.async false

/-! Bit-position account for the nine-factor candidate product itself.
The recursive price charges every factor multiplication, including the
unit-tail multiplication, by the product of operand bit lengths. -/
namespace Cryptopals.RSA61CandidateProductBitWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61SelectedGcd
open RSA61AdmissionScanWork

def productPrice : List Nat → Nat
  | [] => 0
  | factor :: rest =>
      factor.size * rest.prod.size + 1 + productPrice rest

theorem product_positive (factors : List Nat)
    (positive : ∀ factor ∈ factors, 0 < factor) :
    0 < factors.prod := by
  induction factors with
  | nil => simp
  | cons factor rest ih =>
      have head := positive factor (by simp)
      have tail := ih (fun x inside => positive x (by simp [inside]))
      simpa only [List.prod_cons] using Nat.mul_pos head tail

theorem product_price_le (factors : List Nat)
    (positive : ∀ factor ∈ factors, 0 < factor)
    (bounded : factors.prod < 2 ^ 128) :
    productPrice factors ≤ factors.length * 16385 := by
  induction factors with
  | nil => simp [productPrice]
  | cons factor rest ih =>
      have headPositive := positive factor (by simp)
      have tailPositive : ∀ x ∈ rest, 0 < x :=
        fun x inside => positive x (by simp [inside])
      have restProdPositive := product_positive rest tailPositive
      have oneLeFactor : 1 ≤ factor := headPositive
      have oneLeRest : 1 ≤ rest.prod := restProdPositive
      have restLe : rest.prod ≤ factor * rest.prod := by
        simpa only [Nat.one_mul] using
          Nat.mul_le_mul_right rest.prod oneLeFactor
      have factorLe : factor ≤ factor * rest.prod := by
        simpa only [Nat.mul_one] using
          Nat.mul_le_mul_left factor oneLeRest
      have total : factor * rest.prod < 2 ^ 128 := by
        simpa only [List.prod_cons] using bounded
      have restBound := restLe.trans_lt total
      have factorBound := factorLe.trans_lt total
      have tail := ih tailPositive restBound
      have factorSize : factor.size ≤ 128 := Nat.size_le.mpr factorBound
      have restSize : rest.prod.size ≤ 128 := Nat.size_le.mpr restBound
      simp only [productPrice, List.length_cons, Nat.succ_mul]
      nlinarith

theorem factor_positive_p (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolP) :
    ∀ factor ∈ factorList baseP pair, 0 < factor := by
  obtain ⟨firstLower, _, secondLower, _⟩ :=
    pair_scan_ranges 57500 1001 pair inside
  intro factor member
  simp [factorList, baseP_value] at member
  omega

theorem factor_positive_q (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolQ) :
    ∀ factor ∈ factorList baseQ pair, 0 < factor := by
  obtain ⟨firstLower, _, secondLower, _⟩ :=
    pair_scan_ranges 59000 1001 pair inside
  intro factor member
  simp [factorList, baseQ_value] at member
  omega

theorem p_candidate_product_price (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolP) :
    productPrice (factorList baseP pair) ≤ 147465 := by
  have cap : (factorList baseP pair).prod < 2 ^ 128 := by
    have width := RSA61CandidateWidth.p_scan_candidate_lt pair inside
    change (factorList baseP pair).prod + 1 < 2 ^ 128 at width
    omega
  have work := product_price_le (factorList baseP pair)
    (factor_positive_p pair inside) cap
  rw [factor_length_p] at work
  omega

theorem q_candidate_product_price (pair : Nat × Nat)
    (inside : pair ∈ pairScan poolQ) :
    productPrice (factorList baseQ pair) ≤ 147465 := by
  have cap : (factorList baseQ pair).prod < 2 ^ 128 := by
    have width := RSA61CandidateWidth.q_scan_candidate_lt pair inside
    change (factorList baseQ pair).prod + 1 < 2 ^ 128 at width
    omega
  have work := product_price_le (factorList baseQ pair)
    (factor_positive_q pair inside) cap
  rw [factor_length_q] at work
  omega

end Cryptopals.RSA61CandidateProductBitWork
