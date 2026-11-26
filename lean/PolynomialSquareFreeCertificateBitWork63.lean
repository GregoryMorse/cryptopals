import PolynomialCertifiedLayerDegreeWork63
import SquareFreeBitWork63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialSquareFreeCertificateBitWork63

open GF128WordPolynomial GF128WordSquareFree
open SquareFreeBitWork63 PolynomialCertifiedLayerDegreeWork63

abbrev Word := GF128Bit.Word

/-- Execute the same square-free certificate predicate through the bit-costed
Euclidean GCD route. -/
def layerCertifiedWithBitWork (factor : List Word) : Bool × Nat :=
  let gcd := monicGcdWithBitWork factor (derivativeWords factor)
  (decide (gcd.result = [1]), gcd.bitCharge)

theorem layer_certified_bit_result (factor : List Word) :
    (layerCertifiedWithBitWork factor).1 = squareFreeLayerCertified factor := by
  simp [layerCertifiedWithBitWork, squareFreeLayerCertified,
    monic_gcd_bit_result]

theorem layer_certified_bit_charge_le (factor : List Word) (width : Nat)
    (factorBound : factor.length ≤ width)
    (derivativeBound : (derivativeWords factor).length ≤ width) :
    (layerCertifiedWithBitWork factor).2 ≤ monicGcdBitCap width := by
  simpa [layerCertifiedWithBitWork] using
    monic_gcd_bit_charge_le factor (derivativeWords factor) width
      factorBound derivativeBound

def layersCertifiedWithBitWork : List (List Word × Nat) → Bool × Nat
  | [] => (true, 0)
  | entry :: rest =>
      let head := layerCertifiedWithBitWork entry.1
      let tail := layersCertifiedWithBitWork rest
      (head.1 && tail.1, head.2 + tail.2)

theorem layers_certified_bit_result (layers : List (List Word × Nat)) :
    (layersCertifiedWithBitWork layers).1 = squareFreeLayersCertified layers := by
  induction layers with
  | nil => rfl
  | cons entry rest ih =>
      simp [layersCertifiedWithBitWork, squareFreeLayersCertified,
        layer_certified_bit_result, ih]

theorem layers_certified_bit_charge_le (layers : List (List Word × Nat))
    (width : Nat)
    (bounds : ∀ entry ∈ layers,
      entry.1.length ≤ width ∧
        (derivativeWords entry.1).length ≤ width) :
    (layersCertifiedWithBitWork layers).2 ≤
      layers.length * monicGcdBitCap width := by
  induction layers with
  | nil => simp [layersCertifiedWithBitWork]
  | cons entry rest ih =>
      have head := bounds entry List.mem_cons_self
      have tail : ∀ item ∈ rest,
          item.1.length ≤ width ∧
            (derivativeWords item.1).length ≤ width := by
        intro item member
        exact bounds item (List.mem_cons_of_mem _ member)
      have first := layer_certified_bit_charge_le entry.1 width head.1 head.2
      have later := ih tail
      change (layerCertifiedWithBitWork entry.1).2 +
        (layersCertifiedWithBitWork rest).2 ≤
          (rest.length + 1) * monicGcdBitCap width
      calc
        _ ≤ monicGcdBitCap width +
            rest.length * monicGcdBitCap width := Nat.add_le_add first later
        _ = _ := by
          rw [Nat.add_mul]
          omega

theorem accepted_layers_check_bit_charge_le_degree (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (accepted : squareFreeCheckedCertified value nonempty monic = some layers)
    (width : Nat)
    (bounds : ∀ entry ∈ layers,
      entry.1.length ≤ width ∧
        (derivativeWords entry.1).length ≤ width) :
    (layersCertifiedWithBitWork layers).2 ≤
      (denote value).natDegree * monicGcdBitCap width := by
  exact (layers_certified_bit_charge_le layers width bounds).trans
    (Nat.mul_le_mul_right _
      (checked_certified_layer_count_le_degree value nonempty monic
        layers accepted))

/-- The exact checked decomposition, with its final list of GCD predicates
executed by the bit-costed route. -/
def checkedCertifiedWithBitWork (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    Option (List (List Word × Nat)) × Nat :=
  match squareFreeChecked value nonempty monic with
  | none => (none, 0)
  | some layers =>
      let checked := layersCertifiedWithBitWork layers
      (if checked.1 then some layers else none, checked.2)

theorem checked_certified_bit_result (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    (checkedCertifiedWithBitWork value nonempty monic).1 =
      squareFreeCheckedCertified value nonempty monic := by
  cases raw : squareFreeChecked value nonempty monic with
  | none => simp [checkedCertifiedWithBitWork, squareFreeCheckedCertified, raw]
  | some layers =>
      simp [checkedCertifiedWithBitWork, squareFreeCheckedCertified,
        raw, layers_certified_bit_result]

theorem accepted_raw_layers (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (accepted : squareFreeCheckedCertified value nonempty monic = some layers) :
    squareFreeChecked value nonempty monic = some layers := by
  cases raw : squareFreeChecked value nonempty monic with
  | none => simp [squareFreeCheckedCertified, raw] at accepted
  | some current =>
      by_cases check : squareFreeLayersCertified current = true
      · simp [squareFreeCheckedCertified, raw, check] at accepted
        subst current
        rfl
      · simp [squareFreeCheckedCertified, raw, check] at accepted

theorem accepted_checked_certified_bit_charge_le_degree (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (accepted : squareFreeCheckedCertified value nonempty monic = some layers)
    (width : Nat)
    (bounds : ∀ entry ∈ layers,
      entry.1.length ≤ width ∧
        (derivativeWords entry.1).length ≤ width) :
    (checkedCertifiedWithBitWork value nonempty monic).2 ≤
      (denote value).natDegree * monicGcdBitCap width := by
  have raw := accepted_raw_layers value nonempty monic layers accepted
  simpa [checkedCertifiedWithBitWork, raw] using
    accepted_layers_check_bit_charge_le_degree value nonempty monic
      layers accepted width bounds

end Cryptopals.PolynomialSquareFreeCertificateBitWork63
