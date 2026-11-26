import GF128WordFullFactorization

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialCertifiedLayerDegreeWork63

open Polynomial GF128WordPolynomial GF128WordSquareFree
open GF128WordFullFactorization

abbrev Word := GF128Bit.Word

/-- Degree charged by every emitted square-free layer, including its
multiplicity. -/
noncomputable def layerDegreeWeight : List (List Word × Nat) → Nat
  | [] => 0
  | (factor, multiplicity) :: rest =>
      multiplicity * (denote factor).natDegree + layerDegreeWeight rest

theorem yun_product_nonzero (layers : List (List Word × Nat))
    (valid : ValidLayers layers) : yunProduct layers ≠ 0 := by
  induction layers with
  | nil => simp [yunProduct]
  | cons entry rest ih =>
      obtain ⟨factor, multiplicity⟩ := entry
      have head := valid (factor, multiplicity) List.mem_cons_self
      have tail : ValidLayers rest := by
        intro member found
        exact valid member (List.mem_cons_of_mem _ found)
      simpa only [yunProduct] using
        mul_ne_zero (pow_ne_zero _ head.1.ne_zero) (ih tail)

theorem layer_degree_weight_eq_product_degree
    (layers : List (List Word × Nat)) (valid : ValidLayers layers) :
    layerDegreeWeight layers = (yunProduct layers).natDegree := by
  induction layers with
  | nil => simp [layerDegreeWeight, yunProduct]
  | cons entry rest ih =>
      obtain ⟨factor, multiplicity⟩ := entry
      have head := valid (factor, multiplicity) List.mem_cons_self
      have tail : ValidLayers rest := by
        intro member found
        exact valid member (List.mem_cons_of_mem _ found)
      have headNonzero : denote factor ^ multiplicity ≠ 0 :=
        pow_ne_zero _ head.1.ne_zero
      have tailNonzero := yun_product_nonzero rest tail
      simp only [layerDegreeWeight, yunProduct]
      rw [Polynomial.natDegree_mul headNonzero tailNonzero,
        Polynomial.natDegree_pow, ← ih tail]

theorem layer_count_le_degree_weight (layers : List (List Word × Nat))
    (valid : ValidLayers layers) :
    layers.length ≤ layerDegreeWeight layers := by
  induction layers with
  | nil => simp [layerDegreeWeight]
  | cons entry rest ih =>
      obtain ⟨factor, multiplicity⟩ := entry
      have head := valid (factor, multiplicity) List.mem_cons_self
      have tail : ValidLayers rest := by
        intro member found
        exact valid member (List.mem_cons_of_mem _ found)
      have positive : 0 < multiplicity * (denote factor).natDegree :=
        Nat.mul_pos head.2.2 head.2.1
      have restBound := ih tail
      simp only [List.length_cons, layerDegreeWeight]
      omega

theorem checked_certified_layer_count_le_degree (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (accepted : squareFreeCheckedCertified value nonempty monic = some layers) :
    layers.length ≤ (denote value).natDegree := by
  have quality := squareFreeCheckedCertified_sound value nonempty monic
    layers accepted
  calc
    layers.length ≤ layerDegreeWeight layers :=
      layer_count_le_degree_weight layers quality.2.1
    _ = (yunProduct layers).natDegree :=
      layer_degree_weight_eq_product_degree layers quality.2.1
    _ = (denote value).natDegree := congrArg Polynomial.natDegree quality.1

theorem factor_monic_certified_layer_count_le_degree (value : List Word)
    (nonempty : trimWords value ≠ []) (monic : (denote value).Monic) :
    (certifiedSquareFreeLayers value nonempty monic).1.length ≤
      (denote value).natDegree :=
  checked_certified_layer_count_le_degree value nonempty monic _
    (certifiedSquareFreeLayers value nonempty monic).2

end Cryptopals.PolynomialCertifiedLayerDegreeWork63
