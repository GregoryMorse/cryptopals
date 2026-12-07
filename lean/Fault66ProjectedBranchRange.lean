import Fault66CofactorProjection
import Solution8_66
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Bind the cofactor-order screen to the actual prefix recurrence. Every
branch coefficient inspected before the final scalar bit lies below
`2^124 < r`, so the two tested branch points are distinct after a nonzero
eightfold projection. This is a within-candidate distinction, not a proof
that different candidates' SHA input pairs never collide. -/
namespace Cryptopals.Fault66ProjectedBranchRange

open Cryptopals.FaultOracle
open Cryptopals.Fault66CofactorProjection
open Cryptopals.ConcreteCurve

private abbrev Point := (curve 11279326).Point

private theorem coefficient_fold_bound (start k : Nat) (bits : List Bool)
    (initial : start < 2 ^ k) :
    coefficient start bits < 2 ^ (k + bits.length) := by
  induction bits generalizing start k with
  | nil => simpa [coefficient] using initial
  | cons bit rest ih =>
      have next : 2 * start + (if bit then 1 else 0) < 2 ^ (k + 1) := by
        have power : 2 ^ (k + 1) = 2 * 2 ^ k := by
          rw [pow_succ]
          omega
        rw [power]
        cases bit <;> simp <;> omega
      have tail := ih (2 * start + (if bit then 1 else 0))
        (k + 1) next
      change coefficient (2 * start + (if bit then 1 else 0)) rest <
        2 ^ (k + (bit :: rest).length)
      simp only [List.length_cons]
      have exponents : k + (rest.length + 1) =
          (k + 1) + rest.length := by omega
      rw [exponents]
      exact tail

theorem known_coefficient_bound (known : List Bool) :
    coefficient 1 known < 2 ^ (known.length + 1) := by
  have h := coefficient_fold_bound 1 1 known (by decide : 1 < 2 ^ 1)
  simpa only [Nat.add_comm] using h

theorem branch_coefficient_below_124 (known : List Bool) (bit : Bool)
    (lengthBound : known.length ≤ 122) :
    2 * coefficient 1 known + (if bit then 1 else 0) < 2 ^ 124 := by
  have hc := known_coefficient_bound known
  have doubled :
      2 * coefficient 1 known + (if bit then 1 else 0) <
        2 ^ (known.length + 2) := by
    have power : 2 ^ (known.length + 2) =
        2 * 2 ^ (known.length + 1) := by
      rw [show known.length + 2 = (known.length + 1) + 1 by omega, pow_succ]
      omega
    rw [power]
    cases bit <;> simp <;> omega
  exact doubled.trans_le
    (Nat.pow_le_pow_right (by decide) (by omega : known.length + 2 ≤ 124))

theorem tested_branches_distinct (point : Point)
    (nonzero : 8 • point ≠ 0)
    (known : List Bool) (lengthBound : known.length ≤ 122) :
    (2 * coefficient 1 known) • (8 • point) ≠
      (2 * coefficient 1 known + 1) • (8 • point) := by
  intro same
  have first := branch_coefficient_below_124 known false lengthBound
  have second := branch_coefficient_below_124 known true lengthBound
  have equal := projected_small_coefficients_distinct point nonzero
    (2 * coefficient 1 known) (2 * coefficient 1 known + 1)
      (by simpa using first) (by simpa using second) same
  omega

end Cryptopals.Fault66ProjectedBranchRange
