import QuadraticTwistCount
import SchoofTraceCRT

/-! An elementary, unconditional stopping bound for Schoof point counting.
    Each x-coordinate has at most two y-coordinates, so an odd-characteristic
    short curve has between 1 and `2q+1` points. This is weaker than Hasse
    but lets a longer CRT product select the trace without analytic geometry. -/

namespace Cryptopals.SchoofElementaryBound

open Cryptopals.QuadraticTwistCount

variable {K : Type*} [Field K] [Fintype K] [DecidableEq K]

theorem rootCount_le_two (odd : ringChar K ≠ 2) (value : K) :
    rootCount value ≤ 2 := by
  obtain ⟨nonsquare, character⟩ :=
    quadraticChar_exists_neg_one (F := K) odd
  have paired := paired_roots nonsquare value odd character
  omega

theorem affineSolutions_card_le_two_field
    (odd : ringChar K ≠ 2) (f : K → K) :
    Fintype.card (AffineSolutions f) ≤ 2 * Fintype.card K := by
  rw [affineSolutions_card_eq_sum]
  calc
    (∑ x : K, rootCount (f x)) ≤ ∑ _x : K, 2 := by
      apply Finset.sum_le_sum
      intro x _
      exact rootCount_le_two odd (f x)
    _ = 2 * Fintype.card K := by simp [mul_comm]

theorem shortCurve_elementary_card_bounds
    (a b : K) [(shortCurve a b).IsElliptic]
    (odd : ringChar K ≠ 2) :
    1 ≤ Nat.card (shortCurve a b).Point ∧
      Nat.card (shortCurve a b).Point ≤ 2 * Fintype.card K + 1 := by
  rw [shortCurve_card]
  constructor
  · omega
  · have bound := affineSolutions_card_le_two_field odd
      (fun x : K => x ^ 3 + a * x + b)
    omega

theorem shortCurve_elementary_trace_bounds
    (a b : K) [(shortCurve a b).IsElliptic]
    (odd : ringChar K ≠ 2) :
    -(Fintype.card K : ℤ) ≤
        (Fintype.card K : ℤ) + 1 -
          Nat.card (shortCurve a b).Point ∧
      (Fintype.card K : ℤ) + 1 -
          Nat.card (shortCurve a b).Point ≤
        (Fintype.card K : ℤ) := by
  have bounds := shortCurve_elementary_card_bounds a b odd
  omega

/-- A longer auxiliary-prime product needs no Hasse premise: validity of
    each Schoof residue and modulus exceeding `2q` suffice to recover the
    actual curve trace from the host's centered CRT accumulator. -/
theorem schoof_crt_recovers_trace_without_hasse
    (a b : K) [(shortCurve a b).IsElliptic]
    (odd : ringChar K ≠ 2)
    (steps : List Cryptopals.SchoofTraceCRT.TraceInstruction)
    (valid : Cryptopals.SchoofTraceCRT.ValidInstructions
      ((Fintype.card K : ℤ) + 1 - Nat.card (shortCurve a b).Point)
      steps (0, 1))
    (wide : 2 * Fintype.card K <
      (Cryptopals.SchoofTraceCRT.accumulate steps (0, 1)).2.toNat) :
    Cryptopals.SchoofTraceCRT.centeredTrace
      (Cryptopals.SchoofTraceCRT.accumulate steps (0, 1)).1.toNat
      (Cryptopals.SchoofTraceCRT.accumulate steps (0, 1)).2.toNat
      (Fintype.card K) =
        (Fintype.card K : ℤ) + 1 -
          Nat.card (shortCurve a b).Point := by
  obtain ⟨lower, upper⟩ := shortCurve_elementary_trace_bounds a b odd
  exact Cryptopals.SchoofTraceCRT.accumulated_trace_recovers_actual
    ((Fintype.card K : ℤ) + 1 - Nat.card (shortCurve a b).Point)
    steps (Fintype.card K) valid wide lower upper

theorem schoof_crt_recovers_order_without_hasse
    (a b : K) [(shortCurve a b).IsElliptic]
    (odd : ringChar K ≠ 2)
    (steps : List Cryptopals.SchoofTraceCRT.TraceInstruction)
    (valid : Cryptopals.SchoofTraceCRT.ValidInstructions
      ((Fintype.card K : ℤ) + 1 - Nat.card (shortCurve a b).Point)
      steps (0, 1))
    (wide : 2 * Fintype.card K <
      (Cryptopals.SchoofTraceCRT.accumulate steps (0, 1)).2.toNat) :
    (Nat.card (shortCurve a b).Point : ℤ) =
      (Fintype.card K : ℤ) + 1 -
        Cryptopals.SchoofTraceCRT.centeredTrace
          (Cryptopals.SchoofTraceCRT.accumulate steps (0, 1)).1.toNat
          (Cryptopals.SchoofTraceCRT.accumulate steps (0, 1)).2.toNat
          (Fintype.card K) := by
  have trace := schoof_crt_recovers_trace_without_hasse
    a b odd steps valid wide
  omega

end Cryptopals.SchoofElementaryBound
