import AffinePointWork
import BinaryScalarLoop

set_option autoImplicit false

/-! Compose data-dependent manual affine costs through the actual binary
scalar recurrence. The budget is cubic in field width and quadratic in
scalar width, in the explicit elementary arithmetic model. Both signs and
the last doubling are included. Native wall time/ABI and the API's initial
point-membership check are separate from this arithmetic-core projection. -/
namespace Cryptopals.AffineScalarWork

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineArithmeticWork
open Cryptopals.AffinePointWork

variable (p : Nat) [Fact (Nat.Prime p)]

def natural (a : Int) (b : ZMod p) (scalar : Nat)
    (accumulator addend : (curve (a : ZMod p) b).Point) : Nat :=
  if _zero : scalar = 0 then 1 else
    let odd := scalar % 2 = 1
    let updated := if odd then accumulator + addend else accumulator
    (if odd then addition p a b accumulator addend else 0) + addition p a b addend addend +
      3 * (scalar.size + 1) + 8 + natural a b (scalar / 2) updated (addend + addend)
termination_by scalar
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero _zero) (by decide)

theorem halved_size (scalar : Nat) (nonzero : scalar ≠ 0) : (scalar / 2).size + 1 = scalar.size := by
  have recurrence : (Cryptopals.BinaryScalarLoop.counts scalar).1 =
      (Cryptopals.BinaryScalarLoop.counts (scalar / 2)).1 + 1 := by
    rw [Cryptopals.BinaryScalarLoop.counts]
    split
    next zero => contradiction
    · rfl
  simpa only [Cryptopals.BinaryScalarLoop.counts_iterations] using recurrence.symm

theorem natural_bound (a : Int) (b : ZMod p) (bits scalarBits scalar : Nat)
    (within : p < 2 ^ bits) (ha : |a| ≤ p) (scalarBound : scalar.size ≤ scalarBits)
    (accumulator addend : (curve (a : ZMod p) b).Point) :
    natural p a b scalar accumulator addend ≤
      scalar.size * (2 * additionBudget bits + 3 * (scalarBits + 1) + 8) + 1 := by
  induction scalar using Nat.strong_induction_on generalizing accumulator addend with
  | h scalar ih =>
      rw [natural]
      split
      next zero =>
        change scalar = 0 at zero
        simp only [zero, Nat.size_zero, Nat.zero_mul, Nat.zero_add]
        exact le_refl _
      next nonzero =>
        have smaller := Nat.div_lt_self (Nat.pos_of_ne_zero nonzero) (by decide : 1 < 2)
        have halfSize := halved_size scalar nonzero
        have halfBound : (scalar / 2).size ≤ scalarBits := by omega
        let updated := if scalar % 2 = 1 then accumulator + addend else accumulator
        have later := ih (scalar / 2) smaller halfBound updated (addend + addend)
        have selected : (if scalar % 2 = 1 then addition p a b accumulator addend else 0) ≤ additionBudget bits := by
          split
          · exact addition_bound p a b bits within ha accumulator addend
          · exact Nat.zero_le _
        have doubled := addition_bound p a b bits within ha addend addend
        change (if scalar % 2 = 1 then addition p a b accumulator addend else 0) + addition p a b addend addend +
          3 * (scalar.size + 1) + 8 + natural p a b (scalar / 2) updated (addend + addend) ≤ _
        nlinarith

def naturalBudget (bits scalarBits : Nat) : Nat :=
  2 * scalarBits * additionBudget bits + 3 * scalarBits ^ 2 + 11 * scalarBits + 1

theorem natural_cost_bound (a : Int) (b : ZMod p) (bits scalar : Nat)
    (within : p < 2 ^ bits) (ha : |a| ≤ p) (accumulator addend : (curve (a : ZMod p) b).Point) :
    natural p a b scalar accumulator addend ≤ naturalBudget bits scalar.size := by
  have result := natural_bound p a b bits scalar.size scalar within ha (le_refl _) accumulator addend
  calc
    _ ≤ scalar.size * (2 * additionBudget bits + 3 * (scalar.size + 1) + 8) + 1 := result
    _ = _ := by unfold naturalBudget; ring

def signed (a : Int) (b : ZMod p) (point : (curve (a : ZMod p) b).Point) : Int → Nat
  | .ofNat scalar => natural p a b scalar 0 point + scalar.size + 1
  | .negSucc scalar => negation p (a : ZMod p) b point + natural p a b (scalar + 1) 0 (-point) + (scalar + 1).size + 1

def signedBudget (bits scalarBits : Nat) : Nat := naturalBudget bits scalarBits + negationBudget bits + scalarBits + 1

theorem signed_cost_bound (a : Int) (b : ZMod p) (bits : Nat) (scalar : Int)
    (within : p < 2 ^ bits) (ha : |a| ≤ p) (point : (curve (a : ZMod p) b).Point) :
    signed p a b point scalar ≤ signedBudget bits scalar.natAbs.size := by
  cases scalar with
  | ofNat scalar =>
      have result := natural_cost_bound p a b bits scalar within ha 0 point
      unfold signed signedBudget
      simp only [Int.natAbs_ofNat']
      omega
  | negSucc scalar =>
      have result := natural_cost_bound p a b bits (scalar + 1) within ha 0 (-point)
      have negative := negation_bound p (a : ZMod p) b bits within point
      unfold signed signedBudget
      simp only [Int.natAbs_negSucc, Nat.succ_eq_add_one]
      omega

theorem signed_budget_polynomial (bits scalarBits : Nat) :
    signedBudget bits scalarBits =
      2 * scalarBits * (48 * bits ^ 3 + 840 * bits ^ 2 + 2351 * bits + 1774) +
        3 * scalarBits ^ 2 + 12 * scalarBits + 4 * bits ^ 2 + 5 * bits + 6 := by
  unfold signedBudget naturalBudget negationBudget
  rw [addition_budget_polynomial]
  ring

private local instance : Fact (Nat.Prime 233970423115425145524320034830162017933) :=
  ⟨Cryptopals.PrattField.published_field_prime_literal⟩

omit p [Fact (Nat.Prime p)] in
theorem published_curve_eq :
    curve ((-95051 : Int) : ZMod 233970423115425145524320034830162017933) 11279326 =
      Cryptopals.ConcreteCurve.curve 11279326 := by
  norm_num [curve, Cryptopals.ConcreteCurve.curve]
  rfl

omit p [Fact (Nat.Prime p)] in
def publishedPoint (point : (Cryptopals.ConcreteCurve.curve 11279326).Point) :
    (curve ((-95051 : Int) : ZMod 233970423115425145524320034830162017933) 11279326).Point :=
  published_curve_eq.symm ▸ point

omit p [Fact (Nat.Prime p)] in
theorem published_signed_cost (point : (Cryptopals.ConcreteCurve.curve 11279326).Point) (scalar : Int) :
    signed 233970423115425145524320034830162017933 (-95051) 11279326 (publishedPoint point) scalar ≤
      signedBudget 128 scalar.natAbs.size :=
  signed_cost_bound _ _ _ 128 scalar (by decide) (by decide) (publishedPoint point)

omit p [Fact (Nat.Prime p)] in
theorem published_inverse_word_bounds (value : Nat) :
    ∀ state ∈ Cryptopals.EuclidInverseTrace.trace
        (Cryptopals.EuclidCoefficientInvariant.initial value 233970423115425145524320034830162017933),
      state.oldR.size ≤ 128 ∧ state.r.size ≤ 128 ∧ state.oldS.natAbs.size ≤ 128 ∧ state.s.natAbs.size ≤ 128 :=
  Cryptopals.EuclidInverseWork.initial_trace_binary_bounds value _ 128 (by decide) (by decide)

end Cryptopals.AffineScalarWork
