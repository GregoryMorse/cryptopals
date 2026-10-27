import SEAEtaSourceLoop
import SEASeriesReductionWork

set_option autoImplicit false

/-! Reached indices and values of the literal pentagonal seed loop.
The exact first failed guard is already derived by SEAEtaSourceLoop.
Every entered index has square below precision; even the final guard's
unreduced products are at most ten times precision. -/
namespace Cryptopals.SEAEtaEulerBounds

open SEAEtaSourceLoop

def rounds (precision : Nat) : Nat := cutoff precision-1
def bits (precision : Nat) : Nat := (10*precision+1).size

theorem square_le_lower (k : Nat) : k*k ≤ lowerExponent k := by
  by_cases zero : k=0
  · simp only [zero,lowerExponent,Nat.zero_mul,Nat.zero_div,le_refl]
  · unfold lowerExponent
    apply (Nat.le_div_iff_mul_le (by decide : 0<2)).mpr
    have subtract : 3*k-1+1=3*k := by omega
    nlinarith

theorem rounds_inside (precision : Nat) (positive : 0<precision) : rounds precision<cutoff precision := by
  have := cutoff_positive precision positive
  unfold rounds; omega

theorem rounds_square (precision : Nat) (positive : 0<precision) :
    rounds precision*rounds precision<precision :=
  (square_le_lower _).trans_lt (before_cutoff precision _ (rounds_inside precision positive))

theorem rounds_bound (precision : Nat) (positive : 0<precision) : rounds precision<precision := by
  have := cutoff_le_precision precision
  have := cutoff_positive precision positive
  unfold rounds; omega

theorem cutoff_successor (precision : Nat) (positive : 0<precision) : cutoff precision=rounds precision+1 := by
  have := cutoff_positive precision positive
  unfold rounds; omega

theorem cutoff_square (precision : Nat) (positive : 0<precision) :
    cutoff precision*cutoff precision≤3*precision := by
  have small := rounds_square precision positive
  have count := rounds_bound precision positive
  rw [cutoff_successor precision positive]
  nlinarith

theorem reached_square (precision k : Nat) (positive : 0<precision) (reached : k≤cutoff precision) :
    k*k≤3*precision := (Nat.mul_le_mul reached reached).trans (cutoff_square precision positive)

theorem raw_upper_bound (precision k : Nat) (positive : 0<precision) (reached : k≤cutoff precision) :
    k*(3*k+1)≤10*precision := by
  have square := reached_square precision k positive reached
  have index := reached.trans (cutoff_le_precision precision)
  nlinarith

theorem all_temporaries (precision k : Nat) (positive : 0<precision) (reached : k≤cutoff precision) :
    k≤10*precision+1 ∧ 3*k≤10*precision+1 ∧ 3*k-1≤10*precision+1 ∧
    3*k+1≤10*precision+1 ∧ k*(3*k-1)≤10*precision+1 ∧
    k*(3*k+1)≤10*precision+1 ∧ lowerExponent k≤10*precision+1 ∧
    upperExponent k≤10*precision+1 ∧ k+1≤10*precision+1 := by
  have index := reached.trans (cutoff_le_precision precision)
  have upper := raw_upper_bound precision k positive reached
  have lower : k*(3*k-1)≤k*(3*k+1) := Nat.mul_le_mul_left k (by omega)
  have lowerDiv := Nat.div_le_self (k*(3*k-1)) 2
  have upperDiv := Nat.div_le_self (k*(3*k+1)) 2
  unfold lowerExponent upperExponent
  omega

theorem write_absolute (precision n k : Nat) (old : Int) (bounded : old.natAbs≤1) :
    (writeCell precision n k old).natAbs≤1 := by
  unfold writeCell
  split
  · exact bounded
  · split
    · dsimp only
      split
      · simp
      · split
        · simp
        · exact bounded
    · exact bounded

theorem every_prefix_absolute (precision n finish : Nat) : (loopCell precision n finish).natAbs≤1 := by
  induction finish with
  | zero => simp only [loopCell]; split <;> simp
  | succ k ih => exact write_absolute precision n (k+1) _ ih

theorem every_prefix_bits (precision n finish : Nat) : (loopCell precision n finish).natAbs.size≤1 := by
  exact (Nat.size_le_size (every_prefix_absolute precision n finish)).trans (by decide)

theorem while_bits (precision n : Nat) : (whileCell precision n).natAbs.size≤1 :=
  every_prefix_bits precision n (cutoff precision-1)

theorem constant_one (precision : Nat) (positive : 0<precision) : whileCell precision 0=1 := by
  rw [while_cell_correct precision 0 positive positive]
  have exactValue := lower_coefficient 0
  simpa only [lowerExponent,Nat.zero_mul,Nat.zero_div,pow_zero] using exactValue

theorem csharp_long_products (precision k : Nat) (positive : 0<precision)
    (within : precision≤2147483647) (reached : k≤cutoff precision) :
    k*(3*k+1)<9223372036854775807 := by
  have raw := raw_upper_bound precision k positive reached
  omega

end Cryptopals.SEAEtaEulerBounds
