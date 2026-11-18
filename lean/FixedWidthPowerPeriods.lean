import FixedWidthPowerRoundtrip
import Mathlib.GroupTheory.OrderOfElement

set_option autoImplicit false
set_option Elab.async false

/-! Exact periods of positive powers on residues of a product of two
distinct primes. No unit hypothesis is needed on the input residue. -/
namespace Cryptopals.FixedWidthPowerPeriods

open ModularArithmetic FixedWidthUnsignedBytes FixedWidthModularPermutation FixedWidthPowerRoundtrip
open FixedWidthRadixOrder63 (code)

noncomputable def localPeriod (prime value : Nat) : Nat :=
  if (value : ZMod prime) = 0 then 1 else orderOf (value : ZMod prime)

noncomputable def period (p q value : Nat) : Nat :=
  (localPeriod p value).lcm (localPeriod q value)

theorem local_period_dvd (prime value : Nat) (hp : prime.Prime) :
    localPeriod prime value ∣ prime - 1 := by
  let : Fact prime.Prime := ⟨hp⟩
  unfold localPeriod
  by_cases zero : (value : ZMod prime) = 0
  · rw [ite_eq_left zero]
    exact one_dvd _
  · rw [ite_eq_right zero]
    exact orderOf_dvd_iff_pow_eq_one.mpr (ZMod.pow_card_sub_one_eq_one zero)

theorem local_period_positive (prime value : Nat) (hp : prime.Prime) : 0 < localPeriod prime value := by
  have large := hp.two_le
  have divides := local_period_dvd prime value hp
  by_contra failure
  have zero : localPeriod prime value = 0 := by omega
  rw [zero, Nat.zero_dvd] at divides
  omega

theorem period_dvd_global (p q value : Nat) (hp : p.Prime) (hq : q.Prime) :
    period p q value ∣ (p - 1).lcm (q - 1) :=
  Nat.lcm_dvd ((local_period_dvd p value hp).trans (Nat.dvd_lcm_left _ _))
    ((local_period_dvd q value hq).trans (Nat.dvd_lcm_right _ _))

theorem local_power_iff (prime value first second : Nat) (hp : prime.Prime)
    (firstPositive : 0 < first) (secondPositive : 0 < second) :
    value ^ first ≡ value ^ second [MOD prime] ↔ first ≡ second [MOD localPeriod prime value] := by
  let : Fact prime.Prime := ⟨hp⟩
  rw [← ZMod.natCast_eq_natCast_iff, Nat.cast_pow, Nat.cast_pow, localPeriod]
  by_cases zero : (value : ZMod prime) = 0
  · rw [ite_eq_left zero]
    simp only [zero, zero_pow firstPositive.ne', zero_pow secondPositive.ne', Nat.modEq_one]
  · rw [ite_eq_right zero]
    have large := hp.two_le
    have finite : IsOfFinOrder (value : ZMod prime) := isOfFinOrder_iff_pow_eq_one.mpr
      ⟨prime - 1, by omega, ZMod.pow_card_sub_one_eq_one zero⟩
    exact finite.pow_eq_pow_iff_modEq

private theorem coprime_primes {p q : Nat} (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q) :
    p.Coprime q :=
  hp.coprime_iff_not_dvd.mpr fun divides => distinct ((Nat.prime_dvd_prime_iff_eq hp hq).mp divides)

theorem product_power_iff (p q value first second : Nat) (hp : p.Prime) (hq : q.Prime)
    (distinct : p ≠ q) (firstPositive : 0 < first) (secondPositive : 0 < second) :
    powMod value first (p * q) = powMod value second (p * q) ↔ first ≡ second [MOD period p q value] := by
  rw [powMod_eq, powMod_eq]
  change (value ^ first ≡ value ^ second [MOD p * q]) ↔ _
  rw [← Nat.modEq_and_modEq_iff_modEq_mul (coprime_primes hp hq distinct),
    local_power_iff p value first second hp firstPositive secondPositive,
    local_power_iff q value first second hq firstPositive secondPositive]
  exact ⟨fun eq => Nat.mod_lcm eq.1 eq.2,
    fun eq => ⟨eq.of_dvd (Nat.dvd_lcm_left _ _), eq.of_dvd (Nat.dvd_lcm_right _ _)⟩⟩

private theorem eq_of_positive_congruent {a b m : Nat} (ha : 0 < a) (hb : 0 < b)
    (aBound : a ≤ m) (bBound : b ≤ m) (congruent : a ≡ b [MOD m]) : a = b := by
  change a % m = b % m at congruent
  rcases lt_or_eq_of_le aBound with aSmall | rfl
  · rcases lt_or_eq_of_le bBound with bSmall | rfl
    · simpa only [Nat.mod_eq_of_lt aSmall, Nat.mod_eq_of_lt bSmall] using congruent
    · rw [Nat.mod_eq_of_lt aSmall, Nat.mod_self] at congruent
      omega
  · rcases lt_or_eq_of_le bBound with bSmall | rfl
    · rw [Nat.mod_self, Nat.mod_eq_of_lt bSmall] at congruent
      omega
    · rfl

/-- The positive canonical representative uses the period itself when the
ordinary least residue is zero. -/
theorem compatible_positive_exponent_iff (m n first second : Nat) (hm : 0 < m) (hn : 0 < n) :
    (∃! exponent : Nat, 0 < exponent ∧ exponent ≤ m.lcm n ∧
      exponent ≡ first [MOD m] ∧ exponent ≡ second [MOD n]) ↔ first ≡ second [MOD m.gcd n] := by
  constructor
  · rintro ⟨exponent, ⟨_, _, left, right⟩, _⟩
    exact (left.of_dvd (Nat.gcd_dvd_left _ _)).symm.trans (right.of_dvd (Nat.gcd_dvd_right _ _))
  · intro compatible
    let modulus := m.lcm n
    let least := Nat.chineseRemainder' compatible
    let chosen := if least.val = 0 then modulus else least.val
    have range : least.val < modulus := Nat.chineseRemainder'_lt_lcm compatible hm.ne' hn.ne'
    have modulusPositive : 0 < modulus := Nat.lcm_pos hm hn
    have bounds : 0 < chosen ∧ chosen ≤ modulus := by
      by_cases zero : least.val = 0
      · simpa only [chosen, ite_eq_left zero] using And.intro modulusPositive (le_refl modulus)
      · simp only [chosen, ite_eq_right zero]
        omega
    have shifted : chosen ≡ least.val [MOD modulus] := by
      by_cases zero : least.val = 0
      · simp only [chosen, ite_eq_left zero, Nat.ModEq, Nat.mod_self, zero, Nat.zero_mod]
      · change (if least.val = 0 then modulus else least.val) ≡ least.val [MOD modulus]
        rw [ite_eq_right zero]
    have left : chosen ≡ first [MOD m] := (shifted.of_dvd (Nat.dvd_lcm_left _ _)).trans least.property.1
    have right : chosen ≡ second [MOD n] := (shifted.of_dvd (Nat.dvd_lcm_right _ _)).trans least.property.2
    refine ⟨chosen, ⟨bounds.1, bounds.2, left, right⟩, ?_⟩
    rintro other ⟨positive, within, otherLeft, otherRight⟩
    exact eq_of_positive_congruent positive bounds.1 within bounds.2
      (Nat.mod_lcm (otherLeft.trans left.symm) (otherRight.trans right.symm))

theorem product_power_from_local_classes (p q value exponent first second representative : Nat)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (positive : 0 < exponent) (firstPositive : 0 < first) (secondPositive : 0 < second)
    (firstClass : exponent ≡ first [MOD localPeriod p value])
    (secondClass : exponent ≡ second [MOD localPeriod q value])
    (bounded : representative < p * q)
    (firstResidue : representative ≡ powMod value first p [MOD p])
    (secondResidue : representative ≡ powMod value second q [MOD q]) :
    powMod value exponent (p * q) = representative := by
  have localResult (prime localExp : Nat) (primeFact : prime.Prime)
      (divides : prime ∣ p * q) (localPositive : 0 < localExp)
      (localClass : exponent ≡ localExp [MOD localPeriod prime value])
      (localResidue : representative ≡ powMod value localExp prime [MOD prime]) :
      powMod value exponent (p * q) ≡ representative [MOD prime] := by
    have equality := (local_power_iff prime value exponent localExp primeFact positive localPositive).mpr localClass
    rw [powMod_eq, Nat.ModEq, Nat.mod_mod] at localResidue
    rw [powMod_eq, Nat.ModEq, Nat.mod_mod_of_dvd _ divides]
    exact equality.trans localResidue.symm
  have combined := (Nat.modEq_and_modEq_iff_modEq_mul (coprime_primes hp hq distinct)).mp
    ⟨localResult p first hp (Nat.dvd_mul_right p q) firstPositive firstClass firstResidue,
      localResult q second hq (Nat.dvd_mul_left q p) secondPositive secondClass secondResidue⟩
  have resultBound := powMod_bound value exponent (p * q) (Nat.mul_pos hp.pos hq.pos)
  simpa only [Nat.ModEq, Nat.mod_eq_of_lt resultBound, Nat.mod_eq_of_lt bounded] using combined

theorem residue_roundtrip_iff (p q value first second : Nat)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q) (bounded : value < p * q)
    (firstPositive : 0 < first) (secondPositive : 0 < second) :
    powMod (powMod value first (p * q)) second (p * q) = value ↔
      first * second ≡ 1 [MOD period p q value] := by
  have single : powMod value 1 (p * q) = value := by
    rw [powMod_eq, pow_one, Nat.mod_eq_of_lt bounded]
  have roundtrip := product_power_iff p q value (first * second) 1 hp hq distinct
    (Nat.mul_pos firstPositive secondPositive) (by decide)
  rw [single] at roundtrip
  simpa only [nested_power] using roundtrip

theorem block_roundtrip_iff {width p q : Nat} (fits : p * q ≤ 256 ^ width)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (block : ResidueBlock width (p * q)) (first second : Nat)
    (firstPositive : 0 < first) (secondPositive : 0 < second) :
    power fits (Nat.mul_pos hp.pos hq.pos) second (power fits (Nat.mul_pos hp.pos hq.pos) first block) = block ↔
      first * second ≡ 1 [MOD period p q (code 256 block.val.val)] := by
  let value := code 256 block.val.val
  have arithmetic := residue_roundtrip_iff p q value first second hp hq distinct block.property
    firstPositive secondPositive
  constructor
  · intro same
    apply arithmetic.mp
    simpa only [power_value] using congrArg (fun x : ResidueBlock width (p * q) => code 256 x.val.val) same
  · intro certified
    apply (canonicalBlockEquiv width (p * q) fits).injective
    apply Fin.ext
    change code 256 (power fits _ second (power fits _ first block)).val.val = value
    rw [power_value, power_value]
    exact arithmetic.mpr certified

end Cryptopals.FixedWidthPowerPeriods
