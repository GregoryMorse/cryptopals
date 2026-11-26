import PolynomialSquareFreeCertificateBitWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

namespace Cryptopals.PolynomialSquareFreeLayerWidth63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordSquareFree
open GF128WordTraceLength63 PolynomialCertifiedLayerDegreeWork63
open PolynomialSquareFreeCertificateBitWork63
open GF128WordFullFactorization

abbrev Word := GF128Bit.Word

theorem raw_derivative_length_le : ∀ value : List Word,
    (rawDerivative value).length ≤ value.length
  | [] => by simp [rawDerivative]
  | [_] => by simp [rawDerivative]
  | _ :: _ :: rest => by
      have tail := raw_derivative_length_le rest
      simp only [rawDerivative, List.length_cons]
      omega
theorem derivative_length_le (value : List Word) :
    (derivativeWords value).length ≤ value.length :=
  (trimWords_length_le (rawDerivative value)).trans
    (raw_derivative_length_le value)

/-- The checked source recursion emits only trimmed coefficient lists. -/
theorem checked_layers_canonical (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (computed : squareFreeChecked value nonempty monic = some layers) :
    ∀ entry ∈ layers, trimWords entry.1 = entry.1 := by
  rw [squareFreeChecked] at computed
  split_ifs at computed with repeatedUnit derivativeEmpty
  · cases computed
    exact yunLoop_layers_canonical (yunInitial value nonempty)
  · let terminal := (yunLoop (yunInitial value nonempty)).2
    let root := trimWords (squareRootWords terminal.repeated)
    have rootNonempty : trimWords root ≠ [] := by
      dsimp [root]
      rw [trimWords_idempotent]
      exact squareRootWords_trim_nonempty terminal.repeated
        terminal.repeatedNonempty
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
    have rootMonic : (denote root).Monic :=
      yunInitial_squareRoot_monic value nonempty monic
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
    change (squareFreeChecked root rootNonempty rootMonic).map
      (fun factors => (yunLoop (yunInitial value nonempty)).1 ++
        factors.map (fun entry => (entry.1, 2 * entry.2))) = some layers at computed
    cases recursiveResult : squareFreeChecked root rootNonempty rootMonic with
    | none => simp [recursiveResult] at computed
    | some recursiveLayers =>
        have recursiveCanonical := checked_layers_canonical root rootNonempty
          rootMonic recursiveLayers recursiveResult
        simp only [recursiveResult, Option.map_some, Option.some.injEq] at computed
        subst layers
        intro entry member
        rcases List.mem_append.mp member with current | later
        · exact yunLoop_layers_canonical (yunInitial value nonempty) entry current
        · obtain ⟨source, sourceMember, equality⟩ := List.mem_map.mp later
          subst entry
          exact recursiveCanonical source sourceMember
  termination_by (trimWords value).length
  decreasing_by
    simpa only [trimWords_idempotent] using
      yunInitial_squareRoot_length_strict value nonempty monic
        repeatedUnit
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)

theorem layer_degree_le_weight (layers : List (List Word × Nat))
    (valid : ValidLayers layers) (entry : List Word × Nat)
    (member : entry ∈ layers) :
    (denote entry.1).natDegree ≤ layerDegreeWeight layers := by
  induction layers with
  | nil => cases member
  | cons head rest ih =>
      obtain ⟨factor, multiplicity⟩ := head
      have first := valid (factor, multiplicity) List.mem_cons_self
      have tail : ValidLayers rest := by
        intro current found
        exact valid current (List.mem_cons_of_mem _ found)
      rcases List.mem_cons.mp member with same | later
      · subst entry
        have oneLe : 1 ≤ multiplicity := by omega
        have degreeLe : (denote factor).natDegree ≤
            multiplicity * (denote factor).natDegree := by
          calc
            _ = 1 * (denote factor).natDegree := by simp
            _ ≤ multiplicity * (denote factor).natDegree :=
              Nat.mul_le_mul_right _ oneLe
        simp only [layerDegreeWeight]
        omega
      · have restBound := ih tail later
        simp only [layerDegreeWeight]
        omega

theorem accepted_layer_width_le_degree_succ (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (accepted : squareFreeCheckedCertified value nonempty monic = some layers)
    (entry : List Word × Nat) (member : entry ∈ layers) :
    entry.1.length ≤ (denote value).natDegree + 1 ∧
      (derivativeWords entry.1).length ≤ (denote value).natDegree + 1 := by
  have quality := squareFreeCheckedCertified_sound value nonempty monic
    layers accepted
  have raw := accepted_raw_layers value nonempty monic layers accepted
  have canonical := checked_layers_canonical value nonempty monic layers raw
    entry member
  have valid := quality.2.1 entry member
  have layerNonempty : trimWords entry.1 ≠ [] :=
    trimWords_nonempty_of_denote_nonzero entry.1 valid.1.ne_zero
  have layerLength := canonical_length_eq_degree_add_one entry.1 layerNonempty
  rw [canonical] at layerLength
  have degreeBound : (denote entry.1).natDegree ≤
      (denote value).natDegree := by
    calc
      _ ≤ layerDegreeWeight layers :=
        layer_degree_le_weight layers quality.2.1 entry member
      _ = (yunProduct layers).natDegree :=
        layer_degree_weight_eq_product_degree layers quality.2.1
      _ = (denote value).natDegree := congrArg Polynomial.natDegree quality.1
  constructor
  · omega
  · exact (derivative_length_le entry.1).trans (by omega)

theorem accepted_checked_certified_bit_charge_le_input_degree
    (value : List Word) (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (accepted : squareFreeCheckedCertified value nonempty monic = some layers) :
    (checkedCertifiedWithBitWork value nonempty monic).2 ≤
      (denote value).natDegree *
        SquareFreeBitWork63.monicGcdBitCap ((denote value).natDegree + 1) := by
  apply accepted_checked_certified_bit_charge_le_degree value nonempty monic
    layers accepted ((denote value).natDegree + 1)
  intro entry member
  exact accepted_layer_width_le_degree_succ value nonempty monic layers
    accepted entry member

/-- This is the final square-free certificate pass actually reached by every
valid monic factorization entry. -/
theorem factor_monic_checker_bit_charge_le_input_degree
    (value : List Word) (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic) :
    (checkedCertifiedWithBitWork value nonempty monic).2 ≤
      (denote value).natDegree *
        SquareFreeBitWork63.monicGcdBitCap ((denote value).natDegree + 1) :=
  accepted_checked_certified_bit_charge_le_input_degree value nonempty monic
    (certifiedSquareFreeLayers value nonempty monic).1
    (certifiedSquareFreeLayers value nonempty monic).2

end Cryptopals.PolynomialSquareFreeLayerWidth63
