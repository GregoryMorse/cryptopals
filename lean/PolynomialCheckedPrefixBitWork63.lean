import PolynomialWordModMultiplyBitWork63

set_option autoImplicit false
set_option Elab.async false

/-! Bound every arithmetic branch of the checked source's eight-seed EDF
prefix, including seed generation, repeated GCD checks and cubic powering. -/
namespace Cryptopals.PolynomialCheckedPrefixBitWork63

open GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordEDF
open GF128WordTraceLength63 GF128WordDivisionSteps63
open GF128WordMonicGCDBitWork63 GF128BitWork63
open PolynomialWordPower63 PolynomialWordModMultiplyBitWork63
open EdfSource63 EdfProperGcd63 EdfFastPrefix63 EdfCubicIdentity63

abbrev Word := GF128Bit.Word
abbrev BitCap := GF128WordDivisionBitWork63.BitCap

theorem mixed_seed_length_le_three (counter : Nat) :
    (mixedSeed counter).length ≤ 3 := by
  unfold mixedSeed
  exact (trim_words_length_le _).trans (by simp)

theorem power_loop_result_length_le (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (exponent : Nat)
    (base result : List Word) (modulusWidth : modulus.length ≤ 5)
    (baseWidth : base.length ≤ 5) (resultWidth : result.length ≤ 5) :
    (powerLoop modulus nonempty exponent base result).length ≤ 5 := by
  induction exponent using Nat.strong_induction_on generalizing base result with
  | h exponent ih =>
      by_cases zero : exponent = 0
      · subst exponent
        simpa [powerLoop] using resultWidth
      · have smaller : exponent / 2 < exponent :=
          Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)
        have squareWidth := mod_multiply_result_length_le_degree_four
          modulus nonempty base base modulusWidth
        have nextWidth :
            (if exponent % 2 = 1 then
              multiplyMod modulus nonempty result base else result).length ≤ 5 := by
          split
          · exact mod_multiply_result_length_le_degree_four
              modulus nonempty result base modulusWidth
          · exact resultWidth
        rw [powerLoop_step modulus nonempty exponent base result zero]
        exact ih (exponent / 2) smaller _ _ squareWidth nextWidth

theorem power_words_length_le (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (exponent : Nat)
    (modulusWidth : modulus.length ≤ 5) :
    (powerWords modulus nonempty seed exponent).length ≤ 5 := by
  have trimBound := trim_words_length_le modulus
  have baseWidth :
      (DdfCachedArithmetic63.remainder modulus seed nonempty).length ≤ 5 := by
    have short := (divideWords_correct seed modulus nonempty).2
    dsimp only [DdfCachedArithmetic63.remainder]
    omega
  have resultWidth :
      (DdfCachedArithmetic63.remainder modulus [1] nonempty).length ≤ 5 := by
    have short := (divideWords_correct [1] modulus nonempty).2
    dsimp only [DdfCachedArithmetic63.remainder]
    omega
  rw [powerWords]
  exact power_loop_result_length_le modulus nonempty exponent _ _
    modulusWidth baseWidth resultWidth

theorem cubic_seed_length_le (state : EDFBucket) (counter : Nat)
    (modulusWidth : state.value.length ≤ 5) :
    (cubicSeed state.value (mixedSeed counter)
      state.nonempty state.degree).length ≤ 5 := by
  have powerWidth := power_words_length_le state.value
    (mixedSeed counter) state.nonempty
    (componentExponent state.degree) modulusWidth
  unfold cubicSeed addCanonical
  have addWidth := addWords_length_le_max
    (powerWords state.value state.nonempty (mixedSeed counter)
      (componentExponent state.degree)) [1]
  have trimWidth := trim_words_length_le
    (addWords (powerWords state.value state.nonempty (mixedSeed counter)
      (componentExponent state.degree)) [1])
  have limit : max (powerWords state.value state.nonempty
      (mixedSeed counter) (componentExponent state.degree)).length
      ([1] : List Word).length ≤ 5 := by
    simp only [List.length_singleton]
    exact max_le powerWidth (by omega)
  exact trimWidth.trans (addWidth.trans limit)

def attemptBitCharge (state : EDFBucket) (counter : Nat) : Nat :=
  let seed := mixedSeed counter
  let preliminary := (monicGcdWithBitWork state.value seed).bitCharge
  let generated := 770 * 128
  if Proper state seed then generated + 2 * preliminary
  else if candidate state seed = [1] then
    let powered := cubicSeed state.value seed state.nonempty state.degree
    generated + 3 * preliminary +
      powerWordsBitCharge state.value state.nonempty seed
        (componentExponent state.degree) +
      5 * 128 +
      2 * (monicGcdWithBitWork state.value powered).bitCharge
  else generated + 3 * preliminary

def degreeFourGcdCap : Nat :=
  5 * (5 * ((5 + 514) * GF128WordMonicGCDBitWork63.BitCap)) +
    (5 + 256) * GF128WordMonicGCDBitWork63.BitCap

theorem degree_four_gcd_cap_value : degreeFourGcdCap = 1304540160 := by
  decide +kernel

def degreeFourAttemptCap : Nat :=
  770 * 128 + 5 * degreeFourGcdCap + degreeFourPowerCap + 5 * 128

theorem degree_four_attempt_cap_value :
    degreeFourAttemptCap = 533056856960 := by
  decide +kernel

theorem attempt_bit_charge_le_degree_four (state : EDFBucket)
    (counter : Nat) (degreeBound : (denote state.value).natDegree ≤ 4) :
    attemptBitCharge state counter ≤ degreeFourAttemptCap := by
  have canonicalLength := canonical_length_eq_degree_add_one
    state.value state.nonempty
  rw [state.canonical] at canonicalLength
  have width : state.value.length ≤ 5 := by omega
  have seedWidth := mixed_seed_length_le_three counter
  have preliminary :
      (monicGcdWithBitWork state.value (mixedSeed counter)).bitCharge ≤
        degreeFourGcdCap := by
    simpa only [degreeFourGcdCap] using monic_gcd_bit_charge_le_width
      state.value (mixedSeed counter) 5 width (seedWidth.trans (by omega))
  have poweredWidth := cubic_seed_length_le state counter width
  have powered :
      (monicGcdWithBitWork state.value
        (cubicSeed state.value (mixedSeed counter)
          state.nonempty state.degree)).bitCharge ≤ degreeFourGcdCap := by
    simpa only [degreeFourGcdCap] using monic_gcd_bit_charge_le_width
      state.value (cubicSeed state.value (mixedSeed counter)
        state.nonempty state.degree) 5 width poweredWidth
  have degreeLe := (dimensions_pass state).2.1
  have power := cubic_power_bit_charge_le_degree_four
    state.value (mixedSeed counter) state.nonempty state.degree
    width seedWidth (by omega)
  dsimp only [attemptBitCharge, degreeFourAttemptCap]
  by_cases proper : Proper state (mixedSeed counter)
  · simp only [proper, ite_true]
    omega
  · simp only [proper, ite_false]
    by_cases unit : candidate state (mixedSeed counter) = [1]
    · simp only [unit, ite_true]
      omega
    · simp only [unit, ite_false]
      omega

def chargedScan (state : EDFBucket) :
    List Nat → EdfFastPrefix63.Result × Nat
  | [] => (⟨none, 0, 0⟩, 0)
  | counter :: rest =>
      let first := attempt state counter
      match first.selected with
      | some _ => (first, attemptBitCharge state counter)
      | none =>
          let tail := chargedScan state rest
          (⟨tail.1.selected,
              first.gcds + tail.1.gcds,
              first.powers + tail.1.powers⟩,
            attemptBitCharge state counter + tail.2)

theorem charged_scan_result (state : EDFBucket) (remaining : List Nat) :
    (chargedScan state remaining).1 = scan state remaining := by
  induction remaining with
  | nil => rfl
  | cons counter rest ih =>
      cases found : (attempt state counter).selected with
      | none => simp only [chargedScan, scan, found, ih]
      | some seed => simp only [chargedScan, scan, found]

theorem charged_scan_bound (state : EDFBucket) (remaining : List Nat)
    (degreeBound : (denote state.value).natDegree ≤ 4) :
    (chargedScan state remaining).2 ≤
      remaining.length * degreeFourAttemptCap := by
  induction remaining with
  | nil => simp [chargedScan]
  | cons counter rest ih =>
      have first := attempt_bit_charge_le_degree_four
        state counter degreeBound
      have tail := ih
      cases found : (attempt state counter).selected with
      | some seed =>
          simp only [chargedScan, found, List.length_cons]
          calc
            attemptBitCharge state counter ≤ degreeFourAttemptCap := first
            _ ≤ (rest.length + 1) * degreeFourAttemptCap := by
              nlinarith
      | none =>
          simp only [chargedScan, found, List.length_cons]
          calc
            attemptBitCharge state counter + (chargedScan state rest).2 ≤
                degreeFourAttemptCap + rest.length * degreeFourAttemptCap :=
              Nat.add_le_add first tail
            _ = (rest.length + 1) * degreeFourAttemptCap := by ring

def prefixBitCharge (state : EDFBucket) : Nat :=
  (chargedScan state mixedCounters).2

theorem prefix_result (state : EDFBucket) :
    (chargedScan state mixedCounters).1 = runPrefix state :=
  charged_scan_result state mixedCounters

theorem prefix_bit_charge_numeric (state : EDFBucket)
    (degreeBound : (denote state.value).natDegree ≤ 4) :
    prefixBitCharge state ≤ 4264454855680 := by
  have bound := charged_scan_bound state mixedCounters degreeBound
  rw [mixed_counters_length, degree_four_attempt_cap_value] at bound
  exact bound

end Cryptopals.PolynomialCheckedPrefixBitWork63
