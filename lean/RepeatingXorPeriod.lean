import Solution1_5

set_option autoImplicit false

/-! Exhaustive bounded exact-period normalization. Both the candidate period
and the stopping budget are derived from the key, never a known answer.
The divisibility guard is essential: a partial prefix repetition does not
preserve the infinite repeating keystream. -/
namespace Cryptopals.RepeatingXorPeriod

open FixedXor RepeatingXor

def ExactPeriod (key : List Byte) (period : Nat) : Prop :=
  0 < period ∧ period ≤ key.length ∧ key.length % period = 0 ∧
    ∀ index < key.length, key.getD index 0 = key.getD (index % period) 0

def periodTest (key : List Byte) (period : Nat) : Bool :=
  decide (0 < period ∧ period ≤ key.length ∧ key.length % period = 0) &&
    (List.range key.length).all (fun index => key.getD index 0 == key.getD (index % period) 0)

theorem period_test_exact (key : List Byte) (period : Nat) :
    periodTest key period = true ↔ ExactPeriod key period := by
  simp only [periodTest, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, List.mem_range,
    beq_iff_eq, ExactPeriod, and_assoc]

def scan (test : Nat → Bool) : Nat → Nat → Option Nat
  | _, 0 => none
  | cursor, fuel + 1 => if test cursor then some cursor else scan test (cursor + 1) fuel

theorem scan_return (test : Nat → Bool) (fuel cursor result : Nat)
    (returned : scan test cursor fuel = some result) :
    cursor ≤ result ∧ result < cursor + fuel ∧ test result = true := by
  induction fuel generalizing cursor with
  | zero => cases returned
  | succ fuel ih =>
      cases checked : test cursor
      · have later := ih (cursor + 1) (by simpa only [scan, checked, Bool.false_eq_true, ↓reduceIte] using returned)
        exact ⟨by omega, by omega, later.2.2⟩
      · have same : cursor = result := by simpa only [scan, checked, ↓reduceIte, Option.some.injEq] using returned
        subst result
        exact ⟨Nat.le_refl _, by omega, checked⟩

theorem scan_total (test : Nat → Bool) (fuel cursor witness : Nat)
    (lower : cursor ≤ witness) (upper : witness < cursor + fuel) (passes : test witness = true) :
    ∃ result, scan test cursor fuel = some result := by
  induction fuel generalizing cursor with
  | zero => omega
  | succ fuel ih =>
      cases checked : test cursor
      · have different : witness ≠ cursor := by intro equal; subst witness; rw [checked] at passes; cases passes
        obtain ⟨result, returned⟩ := ih (cursor + 1) (by omega) (by omega)
        exact ⟨result, by simpa only [scan, checked, Bool.false_eq_true, ↓reduceIte] using returned⟩
      · exact ⟨cursor, by simp only [scan, checked, ↓reduceIte]⟩

theorem scan_minimal (test : Nat → Bool) (fuel cursor result witness : Nat)
    (returned : scan test cursor fuel = some result) (lower : cursor ≤ witness)
    (upper : witness < cursor + fuel) (passes : test witness = true) : result ≤ witness := by
  induction fuel generalizing cursor with
  | zero => cases returned
  | succ fuel ih =>
      cases checked : test cursor
      · have different : witness ≠ cursor := by intro equal; subst witness; rw [checked] at passes; cases passes
        exact ih (cursor + 1) (by simpa only [scan, checked, Bool.false_eq_true, ↓reduceIte] using returned)
          (by omega) (by omega)
      · have same : cursor = result := by simpa only [scan, checked, ↓reduceIte, Option.some.injEq] using returned
        omega

def choose (key : List Byte) : Option Nat := scan (periodTest key) 1 key.length

def normalize (key : List Byte) : List Byte :=
  match choose key with
  | none => key
  | some period => key.take period

theorem full_length_is_period (key : List Byte) (nonempty : key ≠ []) : ExactPeriod key key.length := by
  have positive : 0 < key.length := Nat.pos_of_ne_zero (fun zero => nonempty (List.length_eq_zero_iff.mp zero))
  refine ⟨positive, Nat.le_refl _, Nat.mod_self _, ?_⟩
  intro index inside
  rw [Nat.mod_eq_of_lt inside]

theorem choose_total (key : List Byte) (nonempty : key ≠ []) : ∃ period, choose key = some period := by
  have valid := (period_test_exact key key.length).2 (full_length_is_period key nonempty)
  exact scan_total (periodTest key) key.length 1 key.length
    (by have positive := (full_length_is_period key nonempty).1; omega) (by omega) valid

theorem choose_sound (key : List Byte) (period : Nat) (returned : choose key = some period) : ExactPeriod key period :=
  (period_test_exact key period).1 ((scan_return (periodTest key) key.length 1 period returned).2.2)

theorem choose_smallest (key : List Byte) (period other : Nat) (returned : choose key = some period)
    (valid : ExactPeriod key other) : period ≤ other :=
  scan_minimal (periodTest key) key.length 1 period other returned
    (by have positive := valid.1; omega) (by have bounded := valid.2.1; omega)
    ((period_test_exact key other).2 valid)

theorem exact_period_keystream (key : List Byte) (period : Nat) (valid : ExactPeriod key period) (position : Nat) :
    keyStream (key.take period) position = keyStream key position := by
  have positive : 0 < key.length := Nat.lt_of_lt_of_le valid.1 valid.2.1
  have within : position % key.length < key.length := Nat.mod_lt position positive
  have matching := valid.2.2.2 (position % key.length) within
  have divides : period ∣ key.length := Nat.dvd_of_mod_eq_zero valid.2.2.1
  rw [Nat.mod_mod_of_dvd position divides] at matching
  unfold keyStream
  rw [List.length_take, Nat.min_eq_left valid.2.1]
  have small : position % period < period := Nat.mod_lt position valid.1
  simpa only [List.getD_eq_getElem?_getD, List.getElem?_take, small, ↓reduceIte] using matching.symm

theorem normalized_keystream (key : List Byte) (position : Nat) :
    keyStream (normalize key) position = keyStream key position := by
  cases chosen : choose key with
  | none => simp only [normalize, chosen]
  | some period =>
      simpa only [normalize, chosen] using exact_period_keystream key period (choose_sound key period chosen) position

theorem normalized_xor (key data : List Byte) (offset : Nat) :
    xorStream (keyStream (normalize key)) offset data = xorStream (keyStream key) offset data := by
  exact congrArg (fun stream => xorStream stream offset data) (funext (normalized_keystream key))

theorem normalized_length_le (key : List Byte) : (normalize key).length ≤ key.length := by
  cases chosen : choose key with
  | none => simp only [normalize, chosen]; exact Nat.le_refl _
  | some period => simpa only [normalize, chosen, List.length_take] using Nat.min_le_right period key.length

theorem normalized_nonempty (key : List Byte) (nonempty : key ≠ []) : normalize key ≠ [] := by
  obtain ⟨period, returned⟩ := choose_total key nonempty
  have valid := choose_sound key period returned
  intro empty
  have length : (normalize key).length = period := by
    simp only [normalize, returned, List.length_take, Nat.min_eq_left valid.2.1]
  rw [empty, List.length_nil] at length
  have positive := valid.1
  omega

theorem normalized_length_minimal (key : List Byte) (nonempty : key ≠ []) (other : Nat)
    (valid : ExactPeriod key other) : (normalize key).length ≤ other := by
  obtain ⟨period, returned⟩ := choose_total key nonempty
  have selected := choose_sound key period returned
  simpa only [normalize, returned, List.length_take, Nat.min_eq_left selected.2.1] using
    choose_smallest key period other returned valid

end Cryptopals.RepeatingXorPeriod
