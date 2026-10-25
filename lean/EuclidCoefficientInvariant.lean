import EuclideanWorkBound
import Mathlib.Tactic.Ring

set_option autoImplicit false

/-! Sharp coefficient bounds for the actual handwritten extended-Euclid
recurrence. Opposite signs and a conserved weighted absolute value bound
every reached coefficient and multiplication temporary by the modulus.
No primality, coprimality or successful-inverse premise is needed. -/
namespace Cryptopals.EuclidCoefficientInvariant

structure State where
  oldR : Nat
  r : Nat
  oldS : Int
  s : Int
  deriving DecidableEq

def next (state : State) : State :=
  let quotient := state.oldR / state.r
  ⟨state.r, state.oldR % state.r, state.s, state.oldS - (quotient : Int) * state.s⟩

structure Valid (modulus : Nat) (state : State) : Prop where
  oldRBound : state.oldR ≤ modulus
  rBound : state.r ≤ modulus
  oldSBound : state.oldS.natAbs ≤ modulus
  sBound : state.s.natAbs ≤ modulus
  opposite : state.oldS * state.s ≤ 0
  weight : state.oldS.natAbs * state.r + state.s.natAbs * state.oldR = modulus

theorem opposite_absolute_difference (oldS s : Int) (quotient : Nat) (opposite : oldS * s ≤ 0) :
    (oldS - (quotient : Int) * s).natAbs = oldS.natAbs + quotient * s.natAbs := by
  apply Int.ofNat_injective
  simp only [Int.ofNat_eq_natCast, Nat.cast_add, Nat.cast_mul, Int.natCast_natAbs]
  rcases mul_nonpos_iff.mp opposite with ⟨oldPositive, newNegative⟩ | ⟨oldNegative, newPositive⟩
  · have productNegative : (quotient : Int) * s ≤ 0 := mul_nonpos_of_nonneg_of_nonpos (by positivity) newNegative
    rw [abs_of_nonneg oldPositive, abs_of_nonpos newNegative, abs_of_nonneg (by omega : 0 ≤ oldS - (quotient : Int) * s)]
    ring
  · have productPositive : 0 ≤ (quotient : Int) * s := mul_nonneg (by positivity) newPositive
    rw [abs_of_nonpos oldNegative, abs_of_nonneg newPositive, abs_of_nonpos (by omega : oldS - (quotient : Int) * s ≤ 0)]
    ring

theorem opposite_preserved (oldS s : Int) (quotient : Nat) (opposite : oldS * s ≤ 0) :
    s * (oldS - (quotient : Int) * s) ≤ 0 := by
  have nonnegative : 0 ≤ (quotient : Int) * (s * s) := mul_nonneg (by positivity) (mul_self_nonneg s)
  calc
    _ = oldS * s - (quotient : Int) * (s * s) := by ring
    _ ≤ 0 := by omega

theorem weight_preserved (modulus : Nat) (state : State) (valid : Valid modulus state) :
    (next state).oldS.natAbs * (next state).r + (next state).s.natAbs * (next state).oldR = modulus := by
  dsimp only [next]
  rw [opposite_absolute_difference state.oldS state.s _ valid.opposite]
  calc
    _ = state.oldS.natAbs * state.r + state.s.natAbs * (state.oldR % state.r + state.r * (state.oldR / state.r)) := by ring
    _ = modulus := by rw [Nat.mod_add_div]; exact valid.weight

theorem next_valid (modulus : Nat) (state : State) (valid : Valid modulus state) (nonzero : state.r ≠ 0) :
    Valid modulus (next state) := by
  have remainderBound := Nat.mod_lt state.oldR (Nat.pos_of_ne_zero nonzero)
  have weight := weight_preserved modulus state valid
  have sBound : (next state).s.natAbs ≤ modulus := by
    have first : (next state).s.natAbs ≤ (next state).s.natAbs * state.r :=
      Nat.le_mul_of_pos_right _ (Nat.pos_of_ne_zero nonzero)
    dsimp only [next] at weight first ⊢
    omega
  exact ⟨valid.rBound, remainderBound.le.trans valid.rBound, valid.sBound, sBound,
    opposite_preserved state.oldS state.s _ valid.opposite, weight⟩

def initial (value modulus : Nat) : State := ⟨value % modulus, modulus, 1, 0⟩

theorem initial_valid (value modulus : Nat) (positive : 0 < modulus) : Valid modulus (initial value modulus) := by
  refine ⟨(Nat.mod_lt value positive).le, le_refl _, ?_, ?_, ?_, ?_⟩ <;>
    simp only [initial, Int.natAbs_one, Int.natAbs_zero, mul_zero, one_mul, zero_mul, add_zero] <;> omega

theorem quotient_bound (modulus : Nat) (state : State) (valid : Valid modulus state) : state.oldR / state.r ≤ modulus :=
  (Nat.div_le_self _ _).trans valid.oldRBound

theorem coefficient_product_bound (modulus : Nat) (state : State) (valid : Valid modulus state) (nonzero : state.r ≠ 0) :
    (((state.oldR / state.r : Nat) : Int) * state.s).natAbs ≤ modulus := by
  have bound := (next_valid modulus state valid nonzero).sBound
  dsimp only [next] at bound
  rw [opposite_absolute_difference state.oldS state.s _ valid.opposite] at bound
  rw [Int.natAbs_mul, Int.natAbs_natCast]
  omega

theorem remainder_product_bound (modulus : Nat) (state : State) (valid : Valid modulus state) :
    state.oldR / state.r * state.r ≤ modulus :=
  (Nat.div_mul_le_self _ _).trans valid.oldRBound

end Cryptopals.EuclidCoefficientInvariant
