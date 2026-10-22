import Rsa39StrongCrt

/-!
Local negative-one root existence, without a root-existence hypothesis.
In a finite cyclic group the unique nonidentity involution lies in a
subgroup exactly when that subgroup has even order. Apply this to the
power-map image, whose order is the group order divided by its gcd with
the exponent. The resulting prime-power count is an explicit integer law.
-/

namespace Cryptopals.Rsa39StrongInvolution

open Cryptopals.Rsa39StrongRoots
open Cryptopals.Rsa39StrongCrt

variable {G : Type*} [CommGroup G] [Fintype G] [IsCyclic G]

theorem cyclic_involution_unique (first second : G)
    (hFirstSquare : first ^ 2 = 1) (hSecondSquare : second ^ 2 = 1)
    (hFirst : first ≠ 1) (hSecond : second ≠ 1) : first = second := by
  classical
  by_contra hDifferent
  have hSubset : ({1, first, second} : Finset G) ⊆ powerRoots 2 (1 : G) := by
    intro value hMember
    simp only [Finset.mem_insert, Finset.mem_singleton] at hMember
    rcases hMember with rfl | rfl | rfl
    · exact (powerRoots_mem (G := G) 2 1 1).mpr (one_pow 2)
    · exact (powerRoots_mem (G := G) 2 1 value).mpr hFirstSquare
    · exact (powerRoots_mem (G := G) 2 1 value).mpr hSecondSquare
  have hAtLeast := Finset.card_le_card hSubset
  have hThree : ({1, first, second} : Finset G).card = 3 := by
    simp [hDifferent, Ne.symm hFirst, Ne.symm hSecond]
  have hAtMost : (powerRoots 2 (1 : G)).card ≤ 2 := by
    simpa only [powerRoots] using (IsCyclic.card_pow_eq_one_le (α := G) (n := 2) (by decide))
  rw [hThree] at hAtLeast
  omega

theorem involution_mem_subgroup_iff_even_card (subgroup : Subgroup G) (minus : G)
    (hSquare : minus ^ 2 = 1) (hMinus : minus ≠ 1) :
    minus ∈ subgroup ↔ 2 ∣ Nat.card subgroup := by
  classical
  constructor
  · intro hMember
    let element : subgroup := ⟨minus, hMember⟩
    have hElementSquare : element ^ 2 = 1 := Subtype.ext hSquare
    have hElementNe : element ≠ 1 := by
      intro hEqual
      exact hMinus (congrArg Subtype.val hEqual)
    have hOrder : orderOf element = 2 := orderOf_eq_prime hElementSquare hElementNe
    rw [← hOrder]
    exact orderOf_dvd_natCard (x := element)
  · intro hEven
    obtain ⟨generator, hGenerator⟩ := IsCyclic.exists_ofOrder_eq_natCard (α := subgroup)
    have hNonzero : orderOf generator ≠ 0 := by
      rw [hGenerator]
      exact Nat.card_pos.ne'
    have hDivides : 2 ∣ orderOf generator := by rwa [hGenerator]
    let half : subgroup := generator ^ (Nat.card subgroup / 2)
    have hOrder : orderOf half = 2 := by
      dsimp only [half]
      rw [← hGenerator]
      exact orderOf_pow_orderOf_div hNonzero hDivides
    have hProperties : half ^ 2 = 1 ∧ half ≠ 1 := orderOf_eq_prime_iff.mp hOrder
    have hGlobalSquare : (half : G) ^ 2 = 1 := congrArg Subtype.val hProperties.1
    have hGlobalNe : (half : G) ≠ 1 := by
      intro hEqual
      exact hProperties.2 (Subtype.ext hEqual)
    have hEqual := cyclic_involution_unique (half : G) minus hGlobalSquare hSquare hGlobalNe hMinus
    exact hEqual ▸ half.property

theorem involution_root_exists_iff (exponent : Nat) (minus : G)
    (hSquare : minus ^ 2 = 1) (hMinus : minus ≠ 1) :
    (∃ value : G, value ^ exponent = minus) ↔
      2 ∣ Fintype.card G / (Fintype.card G).gcd exponent := by
  have h := involution_mem_subgroup_iff_even_card
    (powMonoidHom exponent : G →* G).range minus hSquare hMinus
  rw [IsCyclic.card_powMonoidHom_range] at h
  simpa only [Nat.card_eq_fintype_card, MonoidHom.mem_range, powMonoidHom_apply] using h

theorem involution_root_count (exponent : Nat) (minus : G)
    (hSquare : minus ^ 2 = 1) (hMinus : minus ≠ 1) :
    (powerRoots exponent minus).card =
      if 2 ∣ Fintype.card G / (Fintype.card G).gcd exponent then
        (Fintype.card G).gcd exponent else 0 := by
  classical
  by_cases hEven : 2 ∣ Fintype.card G / (Fintype.card G).gcd exponent
  · rw [ite_eq_left hEven, powerRoots_card_of_root exponent minus
      ((involution_root_exists_iff exponent minus hSquare hMinus).mpr hEven), powerRoots_one_card]
  · rw [ite_eq_right hEven]
    apply Finset.card_eq_zero.mpr
    apply Finset.eq_empty_iff_forall_notMem.mpr
    intro value hMember
    exact hEven ((involution_root_exists_iff exponent minus hSquare hMinus).mp
      ⟨value, (powerRoots_mem exponent minus value).mp hMember⟩)

theorem primePower_minus_one_root_count (prime exponent power : Nat) [NeZero (prime ^ exponent)]
    (hPrime : prime.Prime) (hOdd : prime ≠ 2) (hPositive : 0 < exponent) :
    (powerRoots power (-1 : (ZMod (prime ^ exponent))ˣ)).card =
      if 2 ∣ (prime ^ (exponent - 1) * (prime - 1)) /
          (prime ^ (exponent - 1) * (prime - 1)).gcd power then
        (prime ^ (exponent - 1) * (prime - 1)).gcd power else 0 := by
  have : IsCyclic (ZMod (prime ^ exponent))ˣ :=
    ZMod.isCyclic_units_of_prime_pow prime hPrime hOdd exponent
  have hPrimeLower : 3 ≤ prime := by have := hPrime.two_le; omega
  have hSize : 3 ≤ prime ^ exponent := hPrimeLower.trans (Nat.le_self_pow hPositive.ne' _)
  have : Fact (2 < prime ^ exponent) := ⟨by omega⟩
  have hMinus : (-1 : (ZMod (prime ^ exponent))ˣ) ≠ 1 := by
    intro hEqual
    have hCasts := congrArg (fun unit : (ZMod (prime ^ exponent))ˣ => (unit : ZMod (prime ^ exponent))) hEqual
    exact ZMod.neg_one_ne_one (by simpa only [Units.coe_neg_one, Units.val_one] using hCasts)
  rw [involution_root_count power (-1) (by simp) hMinus,
    ZMod.card_units_eq_totient, Nat.totient_prime_pow hPrime hPositive]

end Cryptopals.Rsa39StrongInvolution
