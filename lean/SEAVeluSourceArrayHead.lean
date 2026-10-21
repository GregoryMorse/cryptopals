import SEAVeluNewtonThree
import Mathlib.Algebra.Polynomial.OfFn
import Mathlib.Algebra.Polynomial.Degree.IsMonicOfDegree
import Mathlib.Data.List.GetD
import Mathlib.Tactic

set_option autoImplicit false

/-! The low-first array indexing used by the Python/C# Vélu target check
selects exactly the top three coefficients of the represented polynomial.
The host's integer modulo operations are represented by values in `ZMod p`
at this boundary. -/
namespace Cryptopals.SEAVeluSourceArrayHead

open Polynomial SEAVeluNewtonThree

noncomputable def listPolynomial {F : Type*} [Semiring F]
    (coefficients : List F) : F[X] := by
  classical
  exact Polynomial.ofFn coefficients.length coefficients.get

def arrayHead {F : Type*} [Zero F] (coefficients : List F) (d : ℕ) :
    Head F :=
  ⟨if 1 ≤ d then coefficients.getD (d - 1) 0 else 0,
   if 2 ≤ d then coefficients.getD (d - 2) 0 else 0,
   if 3 ≤ d then coefficients.getD (d - 3) 0 else 0⟩

/-- The source's division-free Newton calculation on a low-first array. -/
def sourceArrayTarget {F : Type*} [CommRing F]
    (a b : F) (coefficients : List F) : F × F × F :=
  let d := coefficients.length - 1
  let c1 := if 1 ≤ d then coefficients.getD (d - 1) 0 else 0
  let c2 := if 2 ≤ d then coefficients.getD (d - 2) 0 else 0
  let c3 := if 3 ≤ d then coefficients.getD (d - 3) 0 else 0
  let s1 := -c1
  let s2 := c1 * c1 - 2 * c2
  let s3 := -c1 * s2 - c2 * s1 - 3 * c3
  (a - 5 * (6 * s2 + 2 * a * d),
   b - 7 * (10 * s3 + 6 * a * s1 + 4 * b * d), s1)

theorem source_array_target_eq_newton
    {F : Type*} [CommRing F] (a b : F) (coefficients : List F) :
    sourceArrayTarget a b coefficients =
      targetFromHead a b (coefficients.length - 1)
        (arrayHead coefficients (coefficients.length - 1)) := by
  simp only [sourceArrayTarget, targetFromHead, arrayHead,
    secondSum, thirdSum]
  ring_nf

theorem getD_eq_listPolynomial_coeff
    {F : Type*} [Semiring F] (coefficients : List F) (index : ℕ)
    (within : index < coefficients.length) :
    coefficients.getD index 0 =
      (listPolynomial coefficients).coeff index := by
  classical
  rw [List.getD_eq_getElem coefficients 0 within]
  exact (Polynomial.ofFn_coeff_eq_val_of_lt coefficients.get within).symm

theorem listPolynomial_monic_degree
    {F : Type*} [CommRing F] [Nontrivial F]
    (coefficients : List F) (d : Nat)
    (length : coefficients.length = d + 1)
    (top : coefficients.getD d 0 = 1) :
    And (listPolynomial coefficients).Monic
      ((listPolynomial coefficients).natDegree = d) := by
  classical
  have hlt : (listPolynomial coefficients).natDegree < d + 1 := by
    unfold listPolynomial
    have positive : 1 <= coefficients.length := by omega
    have bound := Polynomial.ofFn_natDegree_lt positive coefficients.get
    omega
  have hcoeff : (listPolynomial coefficients).coeff d = 1 :=
    (getD_eq_listPolynomial_coeff coefficients d (by omega)).symm.trans top
  have hmono : IsMonicOfDegree (listPolynomial coefficients) d :=
    (isMonicOfDegree_iff (listPolynomial coefficients) d).2
      (And.intro (by omega) hcoeff)
  exact And.intro hmono.monic hmono.natDegree_eq

theorem array_head_is_polynomial_head
    {F : Type*} [Semiring F] (coefficients : List F) (d : ℕ)
    (length : coefficients.length = d + 1) :
    arrayHead coefficients d =
      ⟨if 1 ≤ d then (listPolynomial coefficients).coeff (d - 1) else 0,
       if 2 ≤ d then (listPolynomial coefficients).coeff (d - 2) else 0,
       if 3 ≤ d then (listPolynomial coefficients).coeff (d - 3) else 0⟩ := by
  unfold arrayHead
  congr 1
  ·
    split_ifs with h
    · exact getD_eq_listPolynomial_coeff coefficients (d - 1) (by omega)
    · rfl
  ·
    split_ifs with h
    · exact getD_eq_listPolynomial_coeff coefficients (d - 2) (by omega)
    · rfl
  ·
    split_ifs with h
    · exact getD_eq_listPolynomial_coeff coefficients (d - 3) (by omega)
    · rfl

theorem source_array_target_eq_polynomial_target
    {F : Type*} [CommRing F] (a b : F) (coefficients : List F)
    (d : ℕ) (length : coefficients.length = d + 1) :
    targetFromHead a b d (arrayHead coefficients d) =
      targetFromHead a b d
        ⟨if 1 ≤ d then (listPolynomial coefficients).coeff (d - 1) else 0,
         if 2 ≤ d then (listPolynomial coefficients).coeff (d - 2) else 0,
         if 3 ≤ d then (listPolynomial coefficients).coeff (d - 3) else 0⟩ := by
  rw [array_head_is_polynomial_head coefficients d length]

theorem source_array_target_eq_polynomial_target'
    {F : Type*} [CommRing F] (a b : F) (coefficients : List F)
    (d : ℕ) (length : coefficients.length = d + 1) :
    sourceArrayTarget a b coefficients =
      targetFromHead a b d
        ⟨if 1 ≤ d then (listPolynomial coefficients).coeff (d - 1) else 0,
         if 2 ≤ d then (listPolynomial coefficients).coeff (d - 2) else 0,
         if 3 ≤ d then (listPolynomial coefficients).coeff (d - 3) else 0⟩ := by
  rw [source_array_target_eq_newton]
  have hd : coefficients.length - 1 = d := by omega
  rw [hd]
  exact source_array_target_eq_polynomial_target a b coefficients d length

end Cryptopals.SEAVeluSourceArrayHead
