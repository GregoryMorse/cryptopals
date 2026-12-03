import RabinManualTargetScan63
import PolynomialCertificatePrimeWork63

set_option autoImplicit false
set_option Elab.async false

/-! Lift the source-shaped manual Rabin scan to every accepted factor. -/
namespace Cryptopals.PolynomialCertificateManualRabinScan63

open PolynomialPostcondition63 PolynomialCertificateRabinWork63
open PolynomialCertificatePrimeWork63 RabinManualTargetScan63

abbrev Entry := SquareFreeSource63.Entry

def manualScanFor (entry : Entry) (good : SquareFreeSource63.Good entry) :
    Bool × Nat :=
  let input := factorInput entry good
  runManualWithWork (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))

theorem manual_scan_for_result (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    (manualScanFor entry good).1 = irreducibleWords entry.1 := by
  unfold manualScanFor
  rw [manual_with_work_result]
  exact (RabinSource63.counted_refines _ _ _).symm.trans
    (counted_for_result entry good)

theorem manual_scan_for_le (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    (manualScanFor entry good).2 <=
      (countedFor entry good).rounds *
        (RabinSource63.targets (factorInput entry good)
          (factor_input_positive entry good)).length := by
  unfold manualScanFor countedFor
  exact manual_scan_le_counted_rounds _ _ _

def manualScanSum : (entries : List Entry) ->
    ((entry : Entry) -> List.Mem entry entries -> SquareFreeSource63.Good entry) -> Nat
  | [], _ => 0
  | entry :: rest, good =>
      (manualScanFor entry (good entry List.mem_cons_self)).2 +
        manualScanSum rest (fun later member =>
          good later (List.mem_cons_of_mem entry member))

theorem manual_scan_sum_le_membership_cells (entries : List Entry)
    (good : (entry : Entry) -> List.Mem entry entries ->
      SquareFreeSource63.Good entry) :
    manualScanSum entries good <= membershipCellsSum entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : (e : Entry) -> List.Mem e rest -> SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem entry member)
      have head := manual_scan_for_le entry first
      have tail := ih later
      change (manualScanFor entry first).2 + manualScanSum rest later <=
        (countedFor entry first).rounds *
          (RabinSource63.targets (factorInput entry first)
            (factor_input_positive entry first)).length +
          membershipCellsSum rest later
      exact Nat.add_le_add head tail

theorem accepted_manual_scan_le_degree_square (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    manualScanSum entries (acceptedGood entries remaining accepted) <=
      2 * remaining * remaining :=
  (manual_scan_sum_le_membership_cells entries
    (acceptedGood entries remaining accepted)).trans
      (accepted_membership_cells_le_degree_square entries remaining accepted)

/-- Each visited target compares two source integers fitting a 32-bit word
on the admitted degree-four route. -/
def manualScanBitCharge (entries : List Entry) (remaining : Nat)
    (accepted : budgetCheck entries remaining = true) : Nat :=
  32 * manualScanSum entries (acceptedGood entries remaining accepted)

theorem accepted_manual_scan_bit_le_four (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true)
    (small : remaining <= 4) :
    manualScanBitCharge entries remaining accepted <= 1024 := by
  have visits := accepted_manual_scan_le_degree_square entries remaining accepted
  unfold manualScanBitCharge
  have square : remaining * remaining <= 16 := by nlinarith
  have visitsBound : manualScanSum entries
      (acceptedGood entries remaining accepted) <= 32 := by nlinarith [visits, square]
  omega

end Cryptopals.PolynomialCertificateManualRabinScan63
