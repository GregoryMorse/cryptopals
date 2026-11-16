import Rsa39StrongLocalCutoff
import Mathlib.Data.Nat.GCD.BigOperators

/-!
CRT root counts across the complete prime-power factorization. The scalar
wrapper lets induction change the modulus without carrying incompatible
finite-type instances. At every nonzero modulus it is exactly the original
finite unit root count, including modulus one for the empty product.
-/

namespace Cryptopals.Rsa39StrongFactorCrt

open Cryptopals.Rsa39StrongRoots
open Cryptopals.Rsa39StrongCrt

noncomputable def unitRootCount (modulus power : Nat) (negative : Bool) : Nat :=
  if hModulus : modulus ≠ 0 then
    let _ : NeZero modulus := ⟨hModulus⟩
    (powerRoots power (if negative then (-1 : (ZMod modulus)ˣ) else 1)).card
  else 0

theorem unitRootCount_eq (modulus power : Nat) [NeZero modulus] (negative : Bool) :
    unitRootCount modulus power negative =
      (powerRoots power (if negative then (-1 : (ZMod modulus)ˣ) else 1)).card := by
  simp only [unitRootCount, dite_eq_left (NeZero.ne modulus)]

theorem unitRootCount_one (power : Nat) (negative : Bool) :
    unitRootCount 1 power negative = 1 := by
  classical
  rw [unitRootCount_eq]
  have hAll : powerRoots power (if negative then (-1 : (ZMod 1)ˣ) else 1) = Finset.univ := by
    ext unit
    simp only [powerRoots_mem, Finset.mem_univ, iff_true]
    exact Subsingleton.elim _ _
  rw [hAll, Finset.card_univ]
  exact Fintype.card_ofSubsingleton (1 : (ZMod 1)ˣ)

theorem unitRootCount_mul (first second power : Nat) (negative : Bool)
    (hFirst : first ≠ 0) (hSecond : second ≠ 0) (hCoprime : first.Coprime second) :
    unitRootCount (first * second) power negative =
      unitRootCount first power negative * unitRootCount second power negative := by
  have : NeZero first := ⟨hFirst⟩
  have : NeZero second := ⟨hSecond⟩
  have : NeZero (first * second) := ⟨Nat.mul_ne_zero hFirst hSecond⟩
  simp only [unitRootCount_eq]
  cases negative with
  | false => exact crt_one_root_count first second hCoprime power
  | true => exact crt_minus_one_root_count first second hCoprime power

theorem unitRootCount_prod {ι : Type*} (indices : Finset ι) (moduli : ι → Nat)
    (power : Nat) (negative : Bool) (hNonzero : ∀ index ∈ indices, moduli index ≠ 0)
    (hCoprime : (indices : Set ι).Pairwise (fun first second => (moduli first).Coprime (moduli second))) :
    unitRootCount (∏ index ∈ indices, moduli index) power negative =
      ∏ index ∈ indices, unitRootCount (moduli index) power negative := by
  classical
  revert hNonzero hCoprime
  induction indices using Finset.induction_on with
  | empty => intro _ _; simp only [Finset.prod_empty, unitRootCount_one]
  | @insert first rest hOutside ih =>
      intro hNonzero hCoprime
      have hRest : ∀ index ∈ rest, moduli index ≠ 0 :=
        fun index hMember => hNonzero index (Finset.mem_insert_of_mem hMember)
      have hRestPair : (rest : Set ι).Pairwise
          (fun first second => (moduli first).Coprime (moduli second)) := by
        intro a ha b hb hDifferent
        exact hCoprime (Finset.mem_insert_of_mem ha) (Finset.mem_insert_of_mem hb) hDifferent
      have hFirstProd : (moduli first).Coprime (∏ index ∈ rest, moduli index) := by
        apply Nat.coprime_prod_right_iff.mpr
        intro second hMember
        exact hCoprime (Finset.mem_insert_self first rest) (Finset.mem_insert_of_mem hMember)
          (by intro hEqual; exact hOutside (hEqual ▸ hMember))
      simp only [Finset.prod_insert hOutside]
      rw [unitRootCount_mul _ _ _ _ (hNonzero first (Finset.mem_insert_self first rest))
        (Finset.prod_ne_zero_iff.mpr hRest) hFirstProd, ih hRest hRestPair]

theorem unitRootCount_factorization (modulus power : Nat) (negative : Bool) (hModulus : modulus ≠ 0) :
    unitRootCount modulus power negative =
      ∏ prime ∈ modulus.primeFactors, unitRootCount (prime ^ modulus.factorization prime) power negative := by
  classical
  have hNonzero : ∀ prime ∈ modulus.primeFactors, prime ^ modulus.factorization prime ≠ 0 := by
    intro prime hMember
    exact pow_ne_zero _ (Nat.prime_of_mem_primeFactors hMember).ne_zero
  have hCoprime : (modulus.primeFactors : Set Nat).Pairwise
      (fun first second => (first ^ modulus.factorization first).Coprime
        (second ^ modulus.factorization second)) := by
    intro first hFirst second hSecond hDifferent
    exact @Nat.pairwise_coprime_pow_primeFactors_factorization modulus
      (⟨first, hFirst⟩ : modulus.primeFactors) (⟨second, hSecond⟩ : modulus.primeFactors)
      (by intro hEqual; exact hDifferent (congrArg Subtype.val hEqual))
  calc
    unitRootCount modulus power negative =
        unitRootCount (∏ prime ∈ modulus.primeFactors, prime ^ modulus.factorization prime) power negative :=
      congrArg (fun value => unitRootCount value power negative)
        (Nat.prod_primeFactors_pow_factorization hModulus)
    _ = _ := unitRootCount_prod modulus.primeFactors _ power negative hNonzero hCoprime

end Cryptopals.Rsa39StrongFactorCrt
