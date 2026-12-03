import RSA61CandidateProductBitWork
import RSA61FindBitWork

set_option autoImplicit false
set_option Elab.async false

/-! Conservatively price both candidate-product evaluations for every
pair in the complete scan lists, even after the first success. One
product builds `candidate`; one checks the Lucas factor product. -/
namespace Cryptopals.RSA61ScanProductBitWork

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open RSA61CandidateProductBitWork
open RSA61FindBitWork

def productScanWork (base pool : List Nat) : Nat :=
  ((pairScan pool).map (fun pair => productPrice (factorList base pair))).sum

theorem sum_price_le {α : Type} (values : List α) (price : α → Nat)
    (bound : Nat) (bounded : ∀ value ∈ values, price value ≤ bound) :
    (values.map price).sum ≤ values.length * bound := by
  induction values with
  | nil => simp
  | cons value rest ih =>
      have head := bounded value (by simp)
      have tail := ih (fun x inside => bounded x (by simp [inside]))
      simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.succ_mul]
      omega

theorem p_product_scan_work_le :
    productScanWork baseP poolP ≤ 1001 * 1001 * 147465 := by
  have work := sum_price_le (pairScan poolP)
    (fun pair => productPrice (factorList baseP pair)) 147465
    (fun pair inside => p_candidate_product_price pair inside)
  have length := (pair_scan_length_le poolP).trans
    (Nat.mul_le_mul (pool_length_le 57500 1001) (pool_length_le 57500 1001))
  change ((pairScan poolP).map
    (fun pair => productPrice (factorList baseP pair))).sum ≤
      1001 * 1001 * 147465
  exact work.trans (Nat.mul_le_mul_right 147465 length)

theorem q_product_scan_work_le :
    productScanWork baseQ poolQ ≤ 1001 * 1001 * 147465 := by
  have work := sum_price_le (pairScan poolQ)
    (fun pair => productPrice (factorList baseQ pair)) 147465
    (fun pair inside => q_candidate_product_price pair inside)
  have length := (pair_scan_length_le poolQ).trans
    (Nat.mul_le_mul (pool_length_le 59000 1001) (pool_length_le 59000 1001))
  change ((pairScan poolQ).map
    (fun pair => productPrice (factorList baseQ pair))).sum ≤
      1001 * 1001 * 147465
  exact work.trans (Nat.mul_le_mul_right 147465 length)

theorem scans_plus_candidate_products_le :
    pSearchBits.2 + qSearchBits.2 + sieveBitWork +
      2 * productScanWork baseP poolP +
      2 * productScanWork baseQ poolQ ≤
        7963564504276260 := by
  have scan := both_scan_bit_work_le
  have p := p_product_scan_work_le
  have q := q_product_scan_work_le
  omega

end Cryptopals.RSA61ScanProductBitWork
