import Mathlib.Tactic

set_option autoImplicit false

/-! Arithmetic five-bit Booth recoding for the historical Go P-256 scalar
path. The overlap bit is the carry from the preceding radix-32 digit. This
file does not assert anything about fault observability in point formulas. -/
namespace Cryptopals.P256Booth

def signedWindow (window : Nat) : Int :=
  if window < 32 then ((window + 1) / 2 : Nat)
  else -(((64 - window) / 2 : Nat) : Int)

def carry (raw : Nat) : Nat := if 16 ≤ raw then 1 else 0

theorem carry_le_one (raw : Nat) : carry raw ≤ 1 := by
  unfold carry
  split_ifs <;> omega

theorem signedWindow_local (raw previous : Nat)
    (hraw : raw < 32) (hprevious : previous ≤ 1) :
    signedWindow (2 * raw + previous) + 32 * (carry raw : Int) =
      (raw : Int) + previous := by
  unfold signedWindow carry
  split_ifs <;> omega

theorem signedWindow_range (window : Nat) (hwindow : window < 64) :
    -16 ≤ signedWindow window ∧ signedWindow window ≤ 16 := by
  unfold signedWindow
  split_ifs <;> omega

/-- Evaluate exactly `n` low-to-high signed windows. The high quotient is
intentionally omitted; `recoded_eq` states when the selected length suffices. -/
def recoded : Nat → Nat → Nat → Int
  | _, _, 0 => 0
  | k, previous, n + 1 =>
      signedWindow (2 * (k % 32) + previous) +
        32 * recoded (k / 32) (carry (k % 32)) n

theorem recoded_eq (n k previous : Nat) (hprevious : previous ≤ 1)
    (hk : k < 16 * 32 ^ n) :
    recoded k previous (n + 1) = (k : Int) + previous := by
  induction n generalizing k previous with
  | zero =>
      have hsmall : k < 16 := by simpa using hk
      have hwindow : 2 * k + previous < 32 := by omega
      simp [recoded, signedWindow, Nat.mod_eq_of_lt (by omega : k < 32),
        hwindow]
      omega
  | succ n ih =>
      have hq : k / 32 < 16 * 32 ^ n := by
        apply (Nat.div_lt_iff_lt_mul (by decide)).2
        calc
          k < 16 * 32 ^ (n + 1) := hk
          _ = (16 * 32 ^ n) * 32 := by ring
      have hraw : k % 32 < 32 := Nat.mod_lt _ (by decide)
      have hcarry : carry (k % 32) ≤ 1 := carry_le_one _
      have hlocal := signedWindow_local (k % 32) previous hraw hprevious
      have htail := ih (k / 32) (carry (k % 32)) hcarry hq
      have hsplit := Nat.mod_add_div k 32
      rw [recoded, htail]
      omega

theorem recoded_256 (k : Nat) (hk : k < 2 ^ 256) :
    recoded k 0 52 = (k : Int) := by
  have hbound : k < 16 * 32 ^ 51 := by omega
  simpa using recoded_eq 51 k 0 (by decide) hbound

/-- The host's shift-and-mask window and the quotient/carry window agree at
each step, including the overlap bit from the previous radix-32 digit. -/
theorem shifted_window_split (k previous : Nat) (hprevious : previous ≤ 1) :
    (2 * k + previous) % 64 = 2 * (k % 32) + previous ∧
      (2 * k + previous) / 32 =
        2 * (k / 32) + carry (k % 32) := by
  have hsplit := Nat.mod_add_div k 32
  have hraw : k % 32 < 32 := Nat.mod_lt _ (by decide)
  unfold carry
  split_ifs <;> omega

/-- The host reads each overlapping window by masking six bits and then
shifts by five bits. -/
def shiftedRecoded : Nat → Nat → Int
  | _, 0 => 0
  | shifted, n + 1 =>
      signedWindow (shifted % 64) + 32 * shiftedRecoded (shifted / 32) n

theorem shiftedRecoded_eq_recoded (n k previous : Nat)
    (hprevious : previous ≤ 1) :
    shiftedRecoded (2 * k + previous) n = recoded k previous n := by
  induction n generalizing k previous with
  | zero => rfl
  | succ n ih =>
      obtain ⟨hwindow, hnext⟩ := shifted_window_split k previous hprevious
      simp only [shiftedRecoded, recoded, hwindow, hnext]
      exact congrArg
        (fun tail : Int => signedWindow (2 * (k % 32) + previous) + 32 * tail)
        (ih (k / 32) (carry (k % 32)) (carry_le_one _))

theorem shiftedRecoded_256 (k : Nat) (hk : k < 2 ^ 256) :
    shiftedRecoded (2 * k) 52 = (k : Int) := by
  rw [show 2 * k = 2 * k + 0 by omega,
    shiftedRecoded_eq_recoded 52 k 0 (by decide)]
  exact recoded_256 k hk

/-- Historical Go 1.8.1 reads the nonfinal six-bit windows at bit indices
`254, 249, ..., 4`, before its final shifted low window. Here `j = 50` is
the first (top) window and `j = 0` is the last nonfinal window. -/
def sourceWindow (k j : Nat) : Nat := (k / 2 ^ (5 * j + 4)) % 64

/-- Every nonfinal window in the historical high-to-low source schedule is
exactly the corresponding window of the mathematical low-to-high recoding. -/
theorem sourceWindow_eq_shifted (k j : Nat) :
    sourceWindow k j = ((2 * k) / 32 ^ (j + 1)) % 64 := by
  have hpow : 32 ^ (j + 1) = 2 * 2 ^ (5 * j + 4) := by
    calc
      32 ^ (j + 1) = 2 ^ (5 * (j + 1)) := by norm_num [pow_mul]
      _ = 2 ^ (1 + (5 * j + 4)) := by congr 1; omega
      _ = 2 * 2 ^ (5 * j + 4) := by simp [pow_add]
  unfold sourceWindow
  rw [hpow, Nat.mul_div_mul_left _ _ (by decide : 0 < 2)]

theorem sourceWindow_top (k : Nat) :
    sourceWindow k 50 = (k / 2 ^ 254) % 64 := by
  norm_num [sourceWindow]

theorem sourceWindow_last (k : Nat) :
    sourceWindow k 0 = (k / 2 ^ 4) % 64 := by
  norm_num [sourceWindow]

theorem sourceWindow_low (k : Nat) :
    (2 * k) % 64 = ((2 * k) / 32 ^ 0) % 64 := by
  simp

/-- The no-fault signed-window group schedule. A concrete curve needs its
usual additive-group laws; this theorem does not model Go's projective code. -/
def groupRecoded {G : Type*} [AddCommGroup G] (point : G) : Nat → Nat → G
  | _, 0 => 0
  | shifted, n + 1 =>
      signedWindow (shifted % 64) • point +
        (32 : Int) • groupRecoded point (shifted / 32) n

theorem groupRecoded_eq {G : Type*} [AddCommGroup G] (point : G)
    (shifted n : Nat) :
    groupRecoded point shifted n = shiftedRecoded shifted n • point := by
  induction n generalizing shifted with
  | zero => simp [groupRecoded, shiftedRecoded]
  | succ n ih =>
      simp only [groupRecoded, shiftedRecoded, add_zsmul, mul_zsmul, ih]

theorem groupRecoded_256 {G : Type*} [AddCommGroup G] (point : G)
    (k : Nat) (hk : k < 2 ^ 256) :
    groupRecoded point (2 * k) 52 = (k : Int) • point := by
  rw [groupRecoded_eq, shiftedRecoded_256 k hk]

end Cryptopals.P256Booth
