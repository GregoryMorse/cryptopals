import SchoofPsi3ActualDiscriminant
import Mathlib.LinearAlgebra.Vandermonde

/-! Root-level form of the depressed quartic discriminant. The fourth
    root is determined by the vanishing cubic coefficient. -/
namespace Cryptopals.SchoofPsi3RootDiscriminant

open Cryptopals.SchoofPsi3Discriminant
open Cryptopals.SchoofPsi3DiscriminantMatrix
open Cryptopals.SchoofPsi3ActualDiscriminant
open Cryptopals.SchoofTorsionRing
open Polynomial

def fourthRoot {R : Type*} [CommRing R] (x y z : R) : R :=
  -(x + y + z)

def rootPairSum {R : Type*} [CommRing R] (x y z : R) : R :=
  let w := fourthRoot x y z
  x*y + x*z + x*w + y*z + y*w + z*w

def rootTripleSum {R : Type*} [CommRing R] (x y z : R) : R :=
  let w := fourthRoot x y z
  x*y*z + x*y*w + x*z*w + y*z*w

def rootProduct {R : Type*} [CommRing R] (x y z : R) : R :=
  x*y*z*fourthRoot x y z

def rootDifferenceProduct {R : Type*} [CommRing R] (x y z : R) : R :=
  let w := fourthRoot x y z
  (y-x)*(z-x)*(w-x)*(z-y)*(w-y)*(w-z)

theorem vandermonde_four
    {R : Type*} [CommRing R] (x y z w : R) :
    (Matrix.vandermonde ![x, y, z, w]).det =
      (y-x)*(z-x)*(w-x)*(z-y)*(w-y)*(w-z) := by
  rw [Matrix.det_vandermonde]
  have h0 : Finset.Ioi (0 : Fin 4) = {1, 2, 3} := by decide
  simp [Fin.prod_univ_succ, h0]
  ring

theorem depressedQuarticDiscriminant_roots
    {R : Type*} [CommRing R] (leading x y z : R) :
    depressedQuarticDiscriminant leading
      (leading * rootPairSum x y z)
      (-leading * rootTripleSum x y z)
      (leading * rootProduct x y z) =
      leading ^ 6 * rootDifferenceProduct x y z ^ 2 := by
  unfold depressedQuarticDiscriminant rootPairSum rootTripleSum
    rootProduct rootDifferenceProduct fourthRoot
  ring

theorem depressedQuartic_factor_roots
    {R : Type*} [CommRing R] (leading x y z : R) :
    depressedQuartic leading
      (leading * rootPairSum x y z)
      (-leading * rootTripleSum x y z)
      (leading * rootProduct x y z) =
      C leading * (X - C x) * (X - C y) * (X - C z) *
        (X - C (fourthRoot x y z)) := by
  unfold depressedQuartic rootPairSum rootTripleSum rootProduct fourthRoot
  simp only [map_mul, map_neg, map_add]
  ring

theorem depressedQuartic_discr_roots
    {R : Type*} [CommRing R] (leading x y z : R)
    (nonzero : leading ≠ 0) :
    (depressedQuartic leading
      (leading * rootPairSum x y z)
      (-leading * rootTripleSum x y z)
      (leading * rootProduct x y z)).discr =
      leading ^ 6 * rootDifferenceProduct x y z ^ 2 := by
  rw [depressedQuartic_discr _ _ _ _ nonzero]
  exact depressedQuarticDiscriminant_roots leading x y z

theorem depressedQuartic_discr_vandermonde
    {R : Type*} [CommRing R] (leading x y z : R)
    (nonzero : leading ≠ 0) :
    (depressedQuartic leading
      (leading * rootPairSum x y z)
      (-leading * rootTripleSum x y z)
      (leading * rootProduct x y z)).discr =
      leading ^ 6 *
        (Matrix.vandermonde ![x, y, z, fourthRoot x y z]).det ^ 2 := by
  rw [depressedQuartic_discr_roots leading x y z nonzero,
    vandermonde_four]
  rfl

theorem depressedQuartic_parameters_unique
    {R : Type*} [CommRing R] (leading q d e q' d' e' : R)
    (same : depressedQuartic leading q d e =
      depressedQuartic leading q' d' e') :
    q = q' ∧ d = d' ∧ e = e' := by
  have hq := congrArg (fun f : Polynomial R => f.coeff 2) same
  have hd := congrArg (fun f : Polynomial R => f.coeff 1) same
  have he := congrArg (fun f : Polynomial R => f.coeff 0) same
  simpa [depressedQuartic] using And.intro hq (And.intro hd he)

theorem depressedQuartic_splitting_factorization
    {K : Type*} [Field K] [IsAlgClosed K]
    (leading q d e : K) (nonzero : leading ≠ 0) :
    ∃ x y z : K, depressedQuartic leading q d e =
      C leading * (X - C x) * (X - C y) * (X - C z) *
        (X - C (fourthRoot x y z)) := by
  let f := depressedQuartic leading q d e
  have degree : f.natDegree = 4 :=
    depressedQuartic_natDegree leading q d e nonzero
  have split : f.Splits := IsAlgClosed.splits f
  have card : f.roots.card = 4 := split.natDegree_eq_card_roots.symm.trans degree
  obtain ⟨x, y, z, w, roots⟩ := Multiset.card_eq_four.mp card
  have lead : f.leadingCoeff = leading := by
    rw [leadingCoeff, degree]
    exact (depressedQuartic_coefficients leading q d e).2.2.2.2
  have next : f.nextCoeff = 0 := by
    rw [nextCoeff, degree]
    exact (depressedQuartic_coefficients leading q d e).2.2.2.1
  have sum : x + y + z + w = 0 := by
    rw [split.nextCoeff_eq_neg_sum_roots_mul_leadingCoeff,
      lead, roots] at next
    have next' : leading = 0 ∨ x + (y + (z + w)) = 0 := by
      simpa using next
    simpa only [← add_assoc] using next'.resolve_left nonzero
  have w_eq : w = fourthRoot x y z := by
    unfold fourthRoot
    linear_combination sum
  have factor := split.eq_prod_roots
  rw [lead, roots] at factor
  refine ⟨x, y, z, ?_⟩
  simpa [f, w_eq, Multiset.map_coe, Multiset.prod_coe,
    ← _root_.mul_assoc] using factor

theorem depressedQuartic_discr_of_factorization
    {R : Type*} [CommRing R] (leading q d e x y z : R)
    (nonzero : leading ≠ 0)
    (factorization : depressedQuartic leading q d e =
      C leading * (X - C x) * (X - C y) * (X - C z) *
        (X - C (fourthRoot x y z))) :
    (depressedQuartic leading q d e).discr =
      leading ^ 6 *
        (Matrix.vandermonde ![x, y, z, fourthRoot x y z]).det ^ 2 := by
  have same : depressedQuartic leading q d e =
      depressedQuartic leading (leading * rootPairSum x y z)
        (-leading * rootTripleSum x y z)
        (leading * rootProduct x y z) :=
    factorization.trans (depressedQuartic_factor_roots leading x y z).symm
  obtain ⟨hq, hd, he⟩ :=
    depressedQuartic_parameters_unique leading q d e _ _ _ same
  rw [hq, hd, he]
  exact depressedQuartic_discr_vandermonde leading x y z nonzero

theorem shortCurve_psi3_discr_of_factorization
    {R : Type*} [CommRing R] (a b x y z : R)
    (three : (3 : R) ≠ 0)
    (factorization : (shortCurve a b).preΨ (3 : ℤ) =
      C (3 : R) * (X - C x) * (X - C y) * (X - C z) *
        (X - C (fourthRoot x y z))) :
    ((shortCurve a b).preΨ (3 : ℤ)).discr =
      (3 : R) ^ 6 *
        (Matrix.vandermonde ![x, y, z, fourthRoot x y z]).det ^ 2 := by
  rw [WeierstrassCurve.preΨ_three, ← hostPsi3_eq_classical,
    hostPsi3_eq_depressedQuartic] at factorization ⊢
  exact depressedQuartic_discr_of_factorization
    3 (6 * a) (12 * b) (-a ^ 2) x y z three factorization

theorem shortCurve_psi3_splitting_factorization
    {K : Type*} [Field K] [IsAlgClosed K]
    (a b : K) (three : (3 : K) ≠ 0) :
    ∃ x y z : K, (shortCurve a b).preΨ (3 : ℤ) =
      C (3 : K) * (X - C x) * (X - C y) * (X - C z) *
        (X - C (fourthRoot x y z)) := by
  obtain ⟨x, y, z, factor⟩ :=
    depressedQuartic_splitting_factorization
      3 (6 * a) (12 * b) (-a ^ 2) three
  refine ⟨x, y, z, ?_⟩
  rwa [WeierstrassCurve.preΨ_three, ← hostPsi3_eq_classical,
    hostPsi3_eq_depressedQuartic]

theorem shortCurve_psi3_discr_vandermonde_exists
    {K : Type*} [Field K] [IsAlgClosed K]
    (a b : K) (three : (3 : K) ≠ 0) :
    ∃ x y z : K,
      ((shortCurve a b).preΨ (3 : ℤ)).discr =
        (3 : K) ^ 6 *
          (Matrix.vandermonde ![x, y, z, fourthRoot x y z]).det ^ 2 := by
  obtain ⟨x, y, z, factor⟩ :=
    shortCurve_psi3_splitting_factorization a b three
  exact ⟨x, y, z,
    shortCurve_psi3_discr_of_factorization a b x y z three factor⟩

theorem shortCurve_psi3_distinct_root_factorization
    {K : Type*} [Field K] [IsAlgClosed K]
    (a b : K) (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0) :
    ∃ x y z : K,
      (shortCurve a b).preΨ (3 : ℤ) =
        C (3 : K) * (X - C x) * (X - C y) * (X - C z) *
          (X - C (fourthRoot x y z)) ∧
      (Matrix.vandermonde ![x, y, z, fourthRoot x y z]).det ≠ 0 := by
  obtain ⟨x, y, z, factor⟩ :=
    shortCurve_psi3_splitting_factorization a b three
  obtain ⟨witness, witness_ne, discr⟩ :=
    shortCurve_psi3_discr_minus_three_square_class
      a b two three nonsingular
  have discr_ne : ((shortCurve a b).preΨ (3 : ℤ)).discr ≠ 0 := by
    rw [discr]
    exact mul_ne_zero (neg_ne_zero.mpr three) (pow_ne_zero 2 witness_ne)
  have vandermonde_ne :
      (Matrix.vandermonde ![x, y, z, fourthRoot x y z]).det ≠ 0 := by
    intro zero
    apply discr_ne
    rw [shortCurve_psi3_discr_of_factorization a b x y z three factor,
      zero]
    ring
  exact ⟨x, y, z, factor, vandermonde_ne⟩

end Cryptopals.SchoofPsi3RootDiscriminant
