import Mathlib.Data.Nat.Prime.Basic
import Mathlib.Data.Nat.GCD.Basic
import Mathlib.Data.Nat.Basic
import Mathlib.Data.Fintype.Fin
import Mathlib.Data.Fintype.Card

set_option autoImplicit false

namespace Cryptopals.PaddingUnitDensity48

theorem nonunit_two_primes_iff (value p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) :
    ¬Nat.Coprime value (p * q) ↔ p ∣ value ∨ q ∣ value := by
  have leftPrime : ¬Nat.Coprime value p ↔ p ∣ value := by
    rw [Nat.coprime_comm]
    exact primeP.dvd_iff_not_coprime.symm
  have rightPrime : ¬Nat.Coprime value q ↔ q ∣ value := by
    rw [Nat.coprime_comm]
    exact primeQ.dvd_iff_not_coprime.symm
  rw [Nat.coprime_mul_iff_right, not_and_or, leftPrime, rightPrime]

theorem large_prime_cannot_divide_two_close (prime start left right : Nat)
    (large : 5 ≤ prime) (before : left < right) (rightBound : right < 4)
    (dividesLeft : prime ∣ start + left)
    (dividesRight : prime ∣ start + right) : False := by
  have dividesDifference : prime ∣ (start + right) - (start + left) :=
    (Nat.dvd_sub_iff_left (by omega : start + left ≤ start + right) dividesLeft).mpr
      dividesRight
  have difference : (start + right) - (start + left) = right - left := by omega
  rw [difference] at dividesDifference
  have primeLe : prime ≤ right - left :=
    Nat.le_of_dvd (by omega) dividesDifference
  omega

theorem two_large_primes_cannot_cover_four (start p q : Nat)
    (largeP : 5 ≤ p) (largeQ : 5 ≤ q)
    (bad0 : p ∣ start ∨ q ∣ start)
    (bad1 : p ∣ start + 1 ∨ q ∣ start + 1)
    (bad2 : p ∣ start + 2 ∨ q ∣ start + 2)
    (bad3 : p ∣ start + 3 ∨ q ∣ start + 3) : False := by
  rcases bad0 with p0 | q0 <;>
    rcases bad1 with p1 | q1 <;>
    rcases bad2 with p2 | q2 <;>
    rcases bad3 with p3 | q3
  all_goals
    first
      | exact large_prime_cannot_divide_two_close p start 0 1 largeP (by omega)
          (by omega) p0 p1
      | exact large_prime_cannot_divide_two_close p start 0 2 largeP (by omega)
          (by omega) p0 p2
      | exact large_prime_cannot_divide_two_close p start 0 3 largeP (by omega)
          (by omega) p0 p3
      | exact large_prime_cannot_divide_two_close p start 1 2 largeP (by omega)
          (by omega) p1 p2
      | exact large_prime_cannot_divide_two_close p start 1 3 largeP (by omega)
          (by omega) p1 p3
      | exact large_prime_cannot_divide_two_close p start 2 3 largeP (by omega)
          (by omega) p2 p3
      | exact large_prime_cannot_divide_two_close q start 0 1 largeQ (by omega)
          (by omega) q0 q1
      | exact large_prime_cannot_divide_two_close q start 0 2 largeQ (by omega)
          (by omega) q0 q2
      | exact large_prime_cannot_divide_two_close q start 1 2 largeQ (by omega)
          (by omega) q1 q2

theorem two_and_large_cannot_cover_four (start q : Nat) (largeQ : 5 ≤ q)
    (bad0 : 2 ∣ start ∨ q ∣ start)
    (bad1 : 2 ∣ start + 1 ∨ q ∣ start + 1)
    (bad2 : 2 ∣ start + 2 ∨ q ∣ start + 2)
    (bad3 : 2 ∣ start + 3 ∨ q ∣ start + 3) : False := by
  have parity : start % 2 = 0 ∨ start % 2 = 1 := by omega
  rcases parity with even | odd
  · have notOne : ¬2 ∣ start + 1 := by omega
    have notThree : ¬2 ∣ start + 3 := by omega
    exact large_prime_cannot_divide_two_close q start 1 3 largeQ
      (by omega) (by omega) (bad1.resolve_left notOne) (bad3.resolve_left notThree)
  · have notZero : ¬2 ∣ start := by omega
    have notTwo : ¬2 ∣ start + 2 := by omega
    exact large_prime_cannot_divide_two_close q start 0 2 largeQ
      (by omega) (by omega) (bad0.resolve_left notZero) (bad2.resolve_left notTwo)

theorem three_and_large_cannot_cover_four (start q : Nat) (largeQ : 5 ≤ q)
    (bad0 : 3 ∣ start ∨ q ∣ start)
    (bad1 : 3 ∣ start + 1 ∨ q ∣ start + 1)
    (bad2 : 3 ∣ start + 2 ∨ q ∣ start + 2)
    (_bad3 : 3 ∣ start + 3 ∨ q ∣ start + 3) : False := by
  have residue : start % 3 = 0 ∨ start % 3 = 1 ∨ start % 3 = 2 := by omega
  rcases residue with zero | one | two
  · have notOne : ¬3 ∣ start + 1 := by omega
    have notTwo : ¬3 ∣ start + 2 := by omega
    exact large_prime_cannot_divide_two_close q start 1 2 largeQ
      (by omega) (by omega) (bad1.resolve_left notOne) (bad2.resolve_left notTwo)
  · have notZero : ¬3 ∣ start := by omega
    have notOne : ¬3 ∣ start + 1 := by omega
    exact large_prime_cannot_divide_two_close q start 0 1 largeQ
      (by omega) (by omega) (bad0.resolve_left notZero) (bad1.resolve_left notOne)
  · have notZero : ¬3 ∣ start := by omega
    have notTwo : ¬3 ∣ start + 2 := by omega
    exact large_prime_cannot_divide_two_close q start 0 2 largeQ
      (by omega) (by omega) (bad0.resolve_left notZero) (bad2.resolve_left notTwo)

theorem two_three_cannot_cover_four (start : Nat)
    (bad0 : 2 ∣ start ∨ 3 ∣ start)
    (bad1 : 2 ∣ start + 1 ∨ 3 ∣ start + 1)
    (bad2 : 2 ∣ start + 2 ∨ 3 ∣ start + 2)
    (bad3 : 2 ∣ start + 3 ∨ 3 ∣ start + 3) : False := by
  omega

theorem ordered_primes_cannot_cover_four (start p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime)
    (distinct : p ≠ q) (ordered : p ≤ q)
    (bad0 : p ∣ start ∨ q ∣ start)
    (bad1 : p ∣ start + 1 ∨ q ∣ start + 1)
    (bad2 : p ∣ start + 2 ∨ q ∣ start + 2)
    (bad3 : p ∣ start + 3 ∨ q ∣ start + 3) : False := by
  have pNotFour : p ≠ 4 := by
    intro equal
    subst p
    exact (by decide : ¬Nat.Prime 4) primeP
  have qNotFour : q ≠ 4 := by
    intro equal
    subst q
    exact (by decide : ¬Nat.Prime 4) primeQ
  by_cases pTwo : p = 2
  · subst p
    by_cases qThree : q = 3
    · subst q
      exact two_three_cannot_cover_four start bad0 bad1 bad2 bad3
    · have qLarge : 5 ≤ q := by
        have qAtLeastTwo := primeQ.two_le
        omega
      exact two_and_large_cannot_cover_four start q qLarge bad0 bad1 bad2 bad3
  · by_cases pThree : p = 3
    · subst p
      have qLarge : 5 ≤ q := by
        have qAtLeastTwo := primeQ.two_le
        omega
      exact three_and_large_cannot_cover_four start q qLarge bad0 bad1 bad2 bad3
    · have pLarge : 5 ≤ p := by
        have pAtLeastTwo := primeP.two_le
        omega
      have qLarge : 5 ≤ q := by omega
      exact two_large_primes_cannot_cover_four start p q pLarge qLarge
        bad0 bad1 bad2 bad3

/-- At least one of any four consecutive values is a unit modulo a product
    of two distinct primes. -/
theorem four_consecutive_contains_unit (start p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q) :
    Nat.Coprime start (p * q) ∨
      Nat.Coprime (start + 1) (p * q) ∨
      Nat.Coprime (start + 2) (p * q) ∨
      Nat.Coprime (start + 3) (p * q) := by
  by_contra noUnit
  simp only [not_or] at noUnit
  rcases noUnit with ⟨not0, not1, not2, not3⟩
  have bad0 := (nonunit_two_primes_iff start p q primeP primeQ).mp not0
  have bad1 := (nonunit_two_primes_iff (start + 1) p q primeP primeQ).mp not1
  have bad2 := (nonunit_two_primes_iff (start + 2) p q primeP primeQ).mp not2
  have bad3 := (nonunit_two_primes_iff (start + 3) p q primeP primeQ).mp not3
  rcases le_total p q with ordered | ordered
  · exact ordered_primes_cannot_cover_four start p q primeP primeQ distinct
      ordered bad0 bad1 bad2 bad3
  · exact ordered_primes_cannot_cover_four start q p primeQ primeP distinct.symm
      ordered (bad0.elim Or.inr Or.inl) (bad1.elim Or.inr Or.inl)
      (bad2.elim Or.inr Or.inl) (bad3.elim Or.inr Or.inl)

theorem four_consecutive_unit_offset (start p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q) :
    ∃ offset : Fin 4, Nat.Coprime (start + offset.val) (p * q) := by
  rcases four_consecutive_contains_unit start p q primeP primeQ distinct with
    zero | one | two | three
  · exact ⟨⟨0, by decide⟩, by simpa using zero⟩
  · exact ⟨⟨1, by decide⟩, one⟩
  · exact ⟨⟨2, by decide⟩, two⟩
  · exact ⟨⟨3, by decide⟩, three⟩

/-- Partition a complete prefix into disjoint blocks of four. Each block
    contributes a distinct unit residue, so the unit count is at least one
    quarter of the prefix width. -/
theorem unit_prefix_card_lower (blocks p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (inside : 3 * (4 * blocks) ≤ p * q) :
    blocks ≤ Fintype.card {target : Fin (p * q) //
      2 * (4 * blocks) ≤ target.val ∧
      target.val < 3 * (4 * blocks) ∧
      Nat.Coprime target.val (p * q)} := by
  classical
  let bound := 4 * blocks
  let offset (index : Fin blocks) : Fin 4 :=
    Classical.choose (four_consecutive_unit_offset
      (2 * bound + 4 * index.val) p q primeP primeQ distinct)
  have offsetUnit (index : Fin blocks) :
      Nat.Coprime (2 * bound + 4 * index.val + (offset index).val) (p * q) :=
    Classical.choose_spec (four_consecutive_unit_offset
      (2 * bound + 4 * index.val) p q primeP primeQ distinct)
  let selected (index : Fin blocks) :
      {target : Fin (p * q) //
        2 * bound ≤ target.val ∧ target.val < 3 * bound ∧
        Nat.Coprime target.val (p * q)} := by
    let candidate := 2 * bound + 4 * index.val + (offset index).val
    have lower : 2 * bound ≤ candidate := by dsimp [candidate]; omega
    have upper : candidate < 3 * bound := by
      have indexBound := index.isLt
      have offsetBound := (offset index).isLt
      dsimp [candidate, bound]
      omega
    have withinModulus : candidate < p * q := by omega
    exact ⟨⟨candidate, withinModulus⟩, ⟨lower, upper, offsetUnit index⟩⟩
  have selectedValue (index : Fin blocks) :
      (selected index).val.val = 2 * bound + 4 * index.val + (offset index).val := rfl
  have injective : Function.Injective selected := by
    intro left right equal
    have equalValues : (selected left).val.val = (selected right).val.val :=
      congrArg (fun value => value.val.val) equal
    rw [selectedValue, selectedValue] at equalValues
    have leftBound := left.isLt
    have rightBound := right.isLt
    have leftOffsetBound := (offset left).isLt
    have rightOffsetBound := (offset right).isLt
    apply Fin.ext
    omega
  simpa only [Fintype.card_fin] using Fintype.card_le_of_injective selected injective

end Cryptopals.PaddingUnitDensity48
