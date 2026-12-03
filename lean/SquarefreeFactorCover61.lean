import Mathlib.Data.List.Fold
import Mathlib.Data.Nat.ChineseRemainder
import Mathlib.Data.Nat.Prime.Basic

set_option autoImplicit false
set_option Elab.async false

/-! A squarefree prime-factor list covers its product under the manual
generalized-CRT fold. This is the variable-factor version of the concrete
fold equalities used by Challenge 61. -/
namespace Cryptopals.SquarefreeFactorCover61

theorem pairwise_coprime_of_prime_nodup (factors : List Nat)
    (prime : ∀ factor ∈ factors, factor.Prime)
    (nodup : factors.Nodup) :
    factors.Pairwise Nat.Coprime := by
  induction factors with
  | nil => exact List.Pairwise.nil
  | cons head tail ih =>
      have headPrime : head.Prime := prime head (by simp)
      have separated : head ∉ tail := (List.nodup_cons.mp nodup).1
      have tailNodup : tail.Nodup := (List.nodup_cons.mp nodup).2
      apply List.pairwise_cons.mpr
      constructor
      · intro value inside
        have valuePrime : value.Prime := prime value (by simp [inside])
        have different : head ≠ value := by
          intro equal
          exact separated (equal ▸ inside)
        apply (headPrime.coprime_iff_not_dvd).mpr
        intro divides
        have eqOrOne := (Nat.dvd_prime valuePrime).mp divides
        exact eqOrOne.elim headPrime.ne_one different
      · exact ih (fun value inside => prime value (by simp [inside]))
          tailNodup

theorem foldl_lcm_eq_prod_of_pairwise (factors : List Nat)
    (pairwise : factors.Pairwise Nat.Coprime) :
    factors.foldl Nat.lcm 1 = factors.prod := by
  rw [List.foldl_eq_foldr]
  induction factors with
  | nil => rfl
  | cons head tail ih =>
      obtain ⟨againstTail, tailPairwise⟩ :=
        List.pairwise_cons.mp pairwise
      have coprimeProduct : head.Coprime tail.prod :=
        Nat.coprime_list_prod_right_iff.mpr againstTail
      simp only [List.foldr_cons, List.prod_cons, ih tailPairwise]
      exact Nat.Coprime.lcm_eq_mul coprimeProduct

theorem foldl_lcm_eq_prod_of_prime_nodup (factors : List Nat)
    (prime : ∀ factor ∈ factors, factor.Prime)
    (nodup : factors.Nodup) :
    factors.foldl Nat.lcm 1 = factors.prod :=
  foldl_lcm_eq_prod_of_pairwise factors
    (pairwise_coprime_of_prime_nodup factors prime nodup)

end Cryptopals.SquarefreeFactorCover61
