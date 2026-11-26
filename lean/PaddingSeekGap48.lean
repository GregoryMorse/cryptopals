import PaddingSourceSeek
import Mathlib.Tactic.Linarith
import Mathlib.Data.Nat.Prime.Basic
import Mathlib.Tactic.NormNum.Prime

set_option autoImplicit false

/-! A family of valid positive-width windows with long consecutive empty
quotient runs. These statements concern the existing sequential `seek` and
do not assert that every such interval is reachable in a full controller run. -/
namespace Cryptopals.PaddingSeekGap48

open PaddingIntervals PaddingSourceSeek

def familyB (scale : Nat) : Int := 256 * (scale + 2)
def familyLower (scale : Nat) : Int := 3 * familyB scale - 2
def familyUpper (scale : Nat) : Int := 3 * familyB scale - 1
def familyModulus (scale : Nat) : Int := 255 * familyLower scale - 1
def familyFuel (scale : Nat) : Nat := 2 * scale + 2

theorem family_domain (scale : Nat) :
    0 < familyB scale ∧
      2 * familyB scale ≤ familyLower scale ∧
      familyLower scale < familyUpper scale ∧
      familyUpper scale < 3 * familyB scale ∧
      3 * familyB scale ≤ familyModulus scale := by
  simp only [familyB, familyLower, familyUpper, familyModulus]
  omega

/-- For quotient at least two, the right endpoint is at most `255*q`, while
    `256*q < 2*b` places the left endpoint strictly above `255*q`. -/
theorem family_window_empty (b quotient : Int) (large : 2 ≤ b)
    (two : 2 ≤ quotient) (short : 256 * quotient < 2 * b) :
    (window (3 * b - 2, 3 * b - 1) (255 * (3 * b - 2) - 1) b quotient).last <
      (window (3 * b - 2, 3 * b - 1) (255 * (3 * b - 2) - 1) b quotient).first := by
  let lower := 3 * b - 2
  let upper := 3 * b - 1
  let modulus := 255 * lower - 1
  let numerator := 2 * b + quotient * modulus
  let endpoint := 3 * b - 1 + quotient * modulus
  have lowerPositive : 0 < lower := by dsimp [lower]; omega
  have upperPositive : 0 < upper := by dsimp [upper]; omega
  have leftAbove : 255 * quotient < ceilDiv numerator upper := by
    by_contra notAbove
    have tooLow : ceilDiv numerator upper ≤ 255 * quotient := by omega
    have bound := (ceiling_division numerator upper (255 * quotient) upperPositive).mp tooLow
    dsimp [numerator, modulus, lower, upper] at bound
    nlinarith
  have rightBelow : endpoint / lower < 255 * quotient + 1 := by
    apply (Int.ediv_lt_iff_lt_mul lowerPositive).mpr
    dsimp [endpoint, modulus, lower, upper]
    nlinarith
  change endpoint / lower < ceilDiv numerator upper
  omega

theorem family_prefix_empty (scale : Nat) (offset : Nat)
    (within : offset < familyFuel scale) :
    (window (familyLower scale, familyUpper scale) (familyModulus scale)
      (familyB scale) (2 + (offset : Int))).last <
      (window (familyLower scale, familyUpper scale) (familyModulus scale)
        (familyB scale) (2 + (offset : Int))).first := by
  have domain := family_domain scale
  have large : 2 ≤ familyB scale := by omega
  have bound : 256 * (2 + (offset : Int)) < 2 * familyB scale := by
    unfold familyFuel at within
    unfold familyB
    omega
  simpa only [familyLower, familyUpper, familyModulus] using
    family_window_empty (familyB scale) (2 + (offset : Int)) large
      (by omega) bound

/-- A sequential seek must inspect every window in a known empty prefix. -/
theorem seek_windows_ge_empty_prefix (interval : Interval) (modulus b first : Int)
    (fuel emptyCount : Nat) (budget : emptyCount ≤ fuel)
    (empty : ∀ offset : Nat, offset < emptyCount →
      (window interval modulus b (first + (offset : Int))).last <
        (window interval modulus b (first + (offset : Int))).first) :
    emptyCount ≤ (seek interval modulus b first fuel).windows := by
  induction emptyCount generalizing first fuel with
  | zero => exact Nat.zero_le _
  | succ emptyCount ih =>
      cases fuel with
      | zero => omega
      | succ fuel =>
          have head := empty 0 (by omega)
          have tail : ∀ offset : Nat, offset < emptyCount →
              (window interval modulus b ((first + 1) + (offset : Int))).last <
                (window interval modulus b ((first + 1) + (offset : Int))).first := by
            intro offset within
            simpa only [Int.natCast_add, Int.natCast_one, add_assoc, add_comm, add_left_comm]
              using empty (offset + 1) (by omega)
          have later := ih (first + 1) fuel (by omega) tail
          have invalid : ¬(window interval modulus b first).first ≤
              (window interval modulus b first).last := by
            have h : (window interval modulus b first).last <
                (window interval modulus b first).first := by
              simpa only [Int.natCast_zero, add_zero] using head
            omega
          rw [seek]
          simp only [invalid]
          change emptyCount + 1 ≤ (seek interval modulus b (first + 1) fuel).windows + 1
          omega

/-- Even with the source's full `3b` window fuel, this valid-domain family
    forces linearly many empty-window iterations before any possible hit. -/
theorem source_seek_long_empty_prefix (scale : Nat) :
    familyFuel scale ≤
      (seek (familyLower scale, familyUpper scale) (familyModulus scale)
        (familyB scale) 2 (3 * familyB scale).toNat).windows := by
  have enough : familyFuel scale ≤ (3 * familyB scale).toNat := by
    unfold familyFuel familyB
    omega
  exact seek_windows_ge_empty_prefix _ _ _ 2 _ _ enough
    (fun offset within => family_prefix_empty scale offset within)

theorem source_seek_windows_unbounded (bound : Nat) :
    ∃ b lower upper modulus : Int,
      0 < b ∧ 2 * b ≤ lower ∧ lower + 1 = upper ∧
        upper < 3 * b ∧ 3 * b ≤ modulus ∧
        bound ≤ (seek (lower, upper) modulus b 2 (3 * b).toNat).windows := by
  refine ⟨familyB bound, familyLower bound, familyUpper bound,
    familyModulus bound, ?_⟩
  have domain := family_domain bound
  have windows := source_seek_long_empty_prefix bound
  have neighbor : familyLower bound + 1 = familyUpper bound := by
    simp only [familyLower, familyUpper]
    omega
  have enough : bound ≤ familyFuel bound := by
    unfold familyFuel
    omega
  exact ⟨domain.1, domain.2.1, neighbor, domain.2.2.2.1,
    domain.2.2.2.2, enough.trans windows⟩

/-- Select a subsequence whose prefix width is an exact power of 256. -/
def byteScale (index : Nat) : Nat := 256 ^ (index + 1) - 2

theorem byte_scale_power (index : Nat) :
    familyB (byteScale index) = ((256 : Nat) ^ (index + 2) : Int) := by
  have positive : 0 < (256 : Nat) ^ index := pow_pos (by decide) _
  have atLeastTwo : 2 ≤ (256 : Nat) ^ (index + 1) := by
    rw [pow_succ]
    omega
  have cancel : (256 : Nat) ^ (index + 1) - 2 + 2 =
      (256 : Nat) ^ (index + 1) := Nat.sub_add_cancel atLeastTwo
  have castCancel : (((256 : Nat) ^ (index + 1) - 2 : Nat) : Int) + 2 =
      ((256 : Nat) ^ (index + 1) : Int) := by
    exact_mod_cast cancel
  simp only [familyB, byteScale]
  rw [castCancel]
  norm_num [pow_succ]
  ac_rfl

theorem byte_modulus_range (index : Nat) :
    let b := familyB (byteScale index)
    256 * b ≤ familyModulus (byteScale index) ∧
      familyModulus (byteScale index) < 65536 * b := by
  have large : 512 ≤ familyB (byteScale index) := by
    unfold familyB
    omega
  simp only [familyModulus, familyLower]
  omega

/-- The long empty scan persists for exact byte-power prefix widths and a
    modulus within the corresponding byte-length range. -/
theorem byte_source_seek_long_empty_prefix (index : Nat) :
    let b : Int := ((256 : Nat) ^ (index + 2) : Int)
    let lower := 3 * b - 2
    let upper := 3 * b - 1
    let modulus := 255 * lower - 1
    familyFuel (byteScale index) ≤
      (seek (lower, upper) modulus b 2 (3 * b).toNat).windows ∧
      256 * b ≤ modulus ∧ modulus < 65536 * b := by
  have same := byte_scale_power index
  have windows := source_seek_long_empty_prefix (byteScale index)
  have range := byte_modulus_range index
  simpa only [same, familyLower, familyUpper, familyModulus] using
    And.intro windows range

theorem byte_power_growth (index : Nat) :
    index + 3 ≤ (256 : Nat) ^ (index + 1) := by
  induction index with
  | zero => norm_num
  | succ index ih =>
      have step : (256 : Nat) ^ (index + 1 + 1) =
          (256 : Nat) ^ (index + 1) * 256 := pow_succ _ _
      rw [step]
      omega

/-- The valid-domain lower bound is unbounded even when `b` is exactly a
    power of 256 and the modulus occupies the corresponding byte range. -/
theorem byte_source_seek_windows_unbounded (bound : Nat) :
    let b : Int := ((256 : Nat) ^ (bound + 2) : Int)
    let lower := 3 * b - 2
    let upper := 3 * b - 1
    let modulus := 255 * lower - 1
    bound ≤ (seek (lower, upper) modulus b 2 (3 * b).toNat).windows ∧
      256 * b ≤ modulus ∧ modulus < 65536 * b := by
  have growth := byte_power_growth bound
  have size : bound ≤ familyFuel (byteScale bound) := by
    unfold familyFuel byteScale
    omega
  have result := byte_source_seek_long_empty_prefix bound
  exact ⟨size.trans result.1, result.2⟩

/-- One concrete six-byte modulus in the family is a product of two distinct
    primes. The long empty prefix is still a property of a valid interval,
    without a claim that the full controller reaches that interval. -/
theorem concrete_semiprime_gap :
    (familyModulus (byteScale 2)).toNat = 645737 * 5088217 ∧
      Nat.Prime 645737 ∧ Nat.Prime 5088217 ∧ 645737 ≠ 5088217 ∧
      256 * familyB (byteScale 2) ≤ familyModulus (byteScale 2) ∧
      familyModulus (byteScale 2) < 65536 * familyB (byteScale 2) ∧
      33554430 ≤
        (seek (familyLower (byteScale 2), familyUpper (byteScale 2))
          (familyModulus (byteScale 2)) (familyB (byteScale 2))
          2 (3 * familyB (byteScale 2)).toNat).windows := by
  have count := source_seek_long_empty_prefix (byteScale 2)
  have range := byte_modulus_range 2
  have numeric : 33554430 = familyFuel (byteScale 2) := by
    norm_num [familyFuel, byteScale]
  constructor
  · norm_num [familyModulus, familyLower, familyB, byteScale]
  constructor
  · norm_num
  constructor
  · norm_num
  constructor
  · norm_num
  constructor
  · exact range.1
  constructor
  · exact range.2
  · rw [numeric]
    exact count

end Cryptopals.PaddingSeekGap48
