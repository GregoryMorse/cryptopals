import PolynomialCertificateEqualityWork63
import GF128WordTrimWork63

set_option autoImplicit false
set_option Elab.async false

/-! Share one manual input trim in the public postcondition, read the
leading word by a recursive list walk, and charge the outer comparison. -/
namespace Cryptopals.PolynomialCertificateOuterWork63

open GF128WordPolynomial GF128WordDivision
open PolynomialCertificateEqualityWork63
open PolynomialCertificateNoDivision63

abbrev Word := GF128Bit.Word
abbrev Result := PolynomialNormalization63.Result

def lastWithWork : List Word → Option Word × Nat
  | [] => (none, 1)
  | head :: [] => (some head, 1)
  | _ :: next :: rest =>
      let tail := lastWithWork (next :: rest)
      (tail.1, 1 + tail.2)

theorem last_with_work_result (value : List Word) (nonempty : value ≠ []) :
    (lastWithWork value).1 = some (value.getLast nonempty) := by
  induction value with
  | nil => contradiction
  | cons head tail ih =>
      cases tail with
      | nil => rfl
      | cons next rest =>
          have later := ih (by simp : next :: rest ≠ [])
          simpa [lastWithWork, List.getLast] using later

theorem last_with_work_le_length (value : List Word) :
    (lastWithWork value).2 ≤ value.length + 1 := by
  induction value with
  | nil => simp [lastWithWork]
  | cons head tail ih =>
      cases tail with
      | nil => simp [lastWithWork]
      | cons next rest =>
          have later := ih
          simp only [List.length_cons] at later
          simp only [lastWithWork, List.length_cons]
          omega

def outerTrimWithWork (value : List Word) : GF128WordTrimWork63.TrimWork :=
  let trimmed := trimWords value
  ⟨trimmed, value.length + 1, trimmed.length, value.length⟩

theorem outer_trim_with_work_result (value : List Word) :
    (outerTrimWithWork value).result = trimWords value := rfl

def outerCertificateCharge (value : List Word) : Nat :=
  let trimmed := outerTrimWithWork value
  trimmed.inspected + trimmed.allocated +
    128 * trimmed.zeroComparisons +
      (lastWithWork trimmed.result).2 + 128

theorem outer_certificate_charge_le (value : List Word) :
    outerCertificateCharge value ≤ 131 * value.length + 130 := by
  have trimmed := GF128WordTraceLength63.trimWords_length_le value
  have last := last_with_work_le_length (trimWords value)
  change value.length + 1 + (trimWords value).length +
      128 * value.length + (lastWithWork (trimWords value)).2 + 128 ≤
        131 * value.length + 130
  omega

def certificateManualOuter (value : List Word) (result : Result) : Bool :=
  let trimmed := (outerTrimWithWork value).result
  match (lastWithWork trimmed).1 with
  | none => false
  | some leading =>
      decide (result.leading = leading) &&
        budgetCheckNoDiv result.entries (trimmed.length - 1) &&
          (equalWordsWithWork
            (PolynomialNormalization63.reconstruct result) trimmed).1

theorem certificate_manual_outer_eq (value : List Word) (result : Result) :
    certificateManualOuter value result = certificateManualEq value result := by
  by_cases nonempty : trimWords value ≠ []
  · have last := last_with_work_result (trimWords value) nonempty
    simp [certificateManualOuter, outerTrimWithWork, last,
      certificateManualEq, nonempty]
  · have empty : trimWords value = [] := not_not.mp nonempty
    simp [certificateManualOuter, outerTrimWithWork, certificateManualEq,
      empty, lastWithWork]

def factorManualOuter (value : List Word) : Option Result :=
  (PolynomialFinalSort63.checked value).bind fun result =>
    if certificateManualOuter value result then some result else none

theorem factor_manual_outer_eq_public (value : List Word) :
    factorManualOuter value = PolynomialPostcondition63.factor value := by
  simp only [factorManualOuter, PolynomialPostcondition63.factor,
    certificate_manual_outer_eq, certificate_manual_eq_eq,
    certificate_no_div_eq]

noncomputable def publicManualOuterCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  publicManualEqCharge value nonempty + outerCertificateCharge value

def publicManualOuterCap (length degree : Nat) : Nat :=
  publicManualEqCap length degree + (131 * length + 130)

theorem public_manual_outer_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    publicManualOuterCharge value nonempty ≤
      publicManualOuterCap value.length (denote value).natDegree := by
  unfold publicManualOuterCharge publicManualOuterCap
  exact Nat.add_le_add
    (public_manual_eq_charge_le value nonempty)
    (outer_certificate_charge_le value)

end Cryptopals.PolynomialCertificateOuterWork63
