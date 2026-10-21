import SEAThreeModularPolynomial

import Mathlib.Tactic

set_option autoImplicit false

/-! The level-three eta Hauptmodul gives both ends of a 3-isogeny.
Elkies, *Elliptic and Modular Curves over Finite Fields*, Section 4,
equation (80): https://people.math.harvard.edu/~elkies/modular.pdf .
These identities are over arbitrary fields, hence also hold after reduction
to good finite characteristic. The geometric statement that the parameter
classifies actual cyclic kernels is a separate modular-curve theorem. -/
namespace Cryptopals.SEAThreeEtaParameter

open SEAThreeModularPolynomial
open Polynomial

def etaRelation {R : Type*} [CommRing R] (h j : R) : R :=
  (h + 27) * (h + 3) ^ 3 - j * h

def sourceJ {F : Type*} [Field F] (h : F) : F :=
  (h + 27) * (h + 3) ^ 3 / h

def quotientJ {F : Type*} [Field F] (h : F) : F :=
  (h + 27) * (h + 243) ^ 3 / h ^ 3

/-- The exact low-first level-three fiber stored by the eta generator is
`[729, 756 - j, 270, 36, 1]`. -/
noncomputable def relationFiber {R : Type*} [CommRing R] (j : R) : R[X] :=
  X ^ 4 + C 36 * X ^ 3 + C 270 * X ^ 2 +
    C (756 - j) * X + C 729

theorem relation_fiber_eval {R : Type*} [CommRing R]
    (h j : R) :
    (relationFiber j).eval h = etaRelation h j := by
  simp [relationFiber, etaRelation]
  ring

theorem eta_fiber_root_nonzero {F : Type*} [Field F]
    (h j : F) (constant : (729 : F) ≠ 0)
    (root : (relationFiber j).eval h = 0) : h ≠ 0 := by
  intro zero
  have relation : etaRelation h j = 0 := by
    simpa [relation_fiber_eval] using root
  have contradiction : (729 : F) = 0 := by
    calc
      (729 : F) = (27 : F) * (3 : F) ^ 3 := by norm_num
      _ = etaRelation h j := by simp [etaRelation, zero]
      _ = 0 := relation
  exact constant contradiction

theorem source_satisfies_eta_relation {F : Type*} [Field F]
    (h : F) (nonzero : h ≠ 0) :
    etaRelation h (sourceJ h) = 0 := by
  unfold etaRelation sourceJ
  field_simp
  ring_nf

theorem source_of_eta_relation {F : Type*} [Field F]
    (h j : F) (nonzero : h ≠ 0)
    (relation : etaRelation h j = 0) :
    j = sourceJ h := by
  unfold etaRelation at relation
  unfold sourceJ
  apply (eq_div_iff nonzero).mpr
  exact (sub_eq_zero.mp relation).symm

/-- Both genus-zero `j` maps commute with every field homomorphism. For
finite fields, this isolates the algebraic part of the Frobenius law from
the separate task of constructing an equivariant kernel parameter. -/
theorem sourceJ_natural {F E : Type*} [Field F] [Field E]
    (f : F →+* E) (h : F) :
    sourceJ (f h) = f (sourceJ h) := by
  simp [sourceJ, map_ofNat]

theorem quotientJ_natural {F E : Type*} [Field F] [Field E]
    (f : F →+* E) (h : F) :
    quotientJ (f h) = f (quotientJ h) := by
  simp [quotientJ, map_ofNat]

theorem eta_relation_natural {R S : Type*} [CommRing R] [CommRing S]
    (f : R →+* S) (h j : R) :
    etaRelation (f h) (f j) = f (etaRelation h j) := by
  simp [etaRelation, map_ofNat]

theorem fricke_swaps_j {F : Type*} [Field F]
    (h : F) (nonzero : h ≠ 0) (three : (3 : F) ≠ 0) :
    sourceJ (729 / h) = quotientJ h := by
  have h729 : (729 : F) ≠ 0 := by
    have power : (729 : F) = (3 : F) ^ 6 := by norm_num
    rw [power]
    exact pow_ne_zero _ three
  have transformed : (729 : F) / h ≠ 0 := div_ne_zero h729 nonzero
  unfold sourceJ quotientJ
  field_simp [nonzero, h729, transformed]
  ring

theorem classical_phi3_vanishes {F : Type*} [Field F]
    (h : F) (nonzero : h ≠ 0) :
    phi3 (sourceJ h) (quotientJ h) = 0 := by
  unfold sourceJ quotientJ phi3
  field_simp
  ring

/-- A noncuspidal root of the level-three eta fiber produces a pair of
`j`-invariants satisfying the classical modular polynomial. This is an
algebraic compatibility result, not yet a finite-field kernel classifier. -/
theorem classical_phi3_of_eta_fiber_root {F : Type*} [Field F]
    (h j : F) (nonzero : h ≠ 0)
    (root : (relationFiber j).eval h = 0) :
    phi3 j (quotientJ h) = 0 := by
  have relation : etaRelation h j = 0 := by
    rwa [relation_fiber_eval] at root
  rw [source_of_eta_relation h j nonzero relation]
  exact classical_phi3_vanishes h nonzero

end Cryptopals.SEAThreeEtaParameter
