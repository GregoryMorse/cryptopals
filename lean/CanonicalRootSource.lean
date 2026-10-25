import CanonicalRootCompletion
import Fault66CanonicalPoint

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The total manual modular-root route equals the canonical field-root
specification. The concrete point lift consequently uses that same root,
with both signs and zero handled explicitly. -/
namespace Cryptopals.CanonicalRootSource

open Cryptopals.CanonicalRootCompletion
open Cryptopals.SEAManualSquareRoot59
open Cryptopals.FaultOracle

def root (p : Nat) [Fact (Nat.Prime p)] (value : ZMod p) : Option Nat :=
  match manualRoot p (p - 2) value with
  | .ok result => result
  | .error _ => none

theorem root_some_iff (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (value : ZMod p) (answer : Nat) :
    root p value = some answer ↔ manualRoot p (p - 2) value = .ok (some answer) := by
  obtain ⟨result, found⟩ := manual_total p large value
  simp only [root, found, Except.ok.injEq]

theorem root_none_iff (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (value : ZMod p) :
    root p value = none ↔ ¬IsSquare value := by
  obtain ⟨result, found⟩ := manual_total p large value
  have iff := manual_none_exact p large value
  simpa only [root, found, Except.ok.injEq] using iff

theorem root_sound (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (value : ZMod p) (answer : Nat)
    (found : root p value = some answer) :
    (answer : ZMod p) ^ 2 = value ∧ answer < p ∧ answer ≤ p - answer := by
  have manual := (root_some_iff p large value answer).1 found
  exact ⟨(manual_root_sound p large (p - 2) value answer manual).1,
    (manual_root_sound p large (p - 2) value answer manual).2,
    manual_canonical p large (p - 2) value answer manual⟩

theorem canonical_field_value (p answer : Nat) [Fact (Nat.Prime p)]
    (bounded : answer < p) (smaller : answer ≤ p - answer) :
    (answer : ZMod p).val ≤ (-(answer : ZMod p)).val := by
  have value : (answer : ZMod p).val = answer := by
    rw [ZMod.val_natCast, Nat.mod_eq_of_lt bounded]
  by_cases zero : (answer : ZMod p) = 0
  · simp only [zero, neg_zero]
    exact le_refl _
  · rw [ZMod.neg_val, ite_eq_right zero, value]
    exact smaller

theorem root_some_spec (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (value : ZMod p) (answer : Nat)
    (found : root p value = some answer) : canonicalSquareRoot p value = some (answer : ZMod p) := by
  obtain ⟨square, bounded, smaller⟩ := root_sound p large value answer found
  exact canonical_square_root_of_solution p value (answer : ZMod p)
    (by simpa only [pow_two] using square) (canonical_field_value p answer bounded smaller)

theorem root_field_spec (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p) (value : ZMod p) :
    Option.map (fun answer : Nat => (answer : ZMod p)) (root p value) = canonicalSquareRoot p value := by
  cases found : root p value with
  | some answer =>
      rw [Option.map_some, root_some_spec p large value answer found]
  | none =>
      have nonsquare := (root_none_iff p large value).1 found
      have absent : ¬∃ candidate : ZMod p, candidate * candidate = value := by
        rintro ⟨candidate, square⟩
        exact nonsquare ⟨candidate, square.symm⟩
      simp only [Option.map_none, canonicalSquareRoot, dite_eq_right absent]

theorem root_of_canonical_solution (p : Nat) [Fact (Nat.Prime p)] (large : 2 < p)
    (value candidate : ZMod p) (square : candidate * candidate = value)
    (smaller : candidate.val ≤ (-candidate).val) : root p value = some candidate.val := by
  have available : IsSquare value := ⟨candidate, square.symm⟩
  have notNone : root p value ≠ none := by
    intro none
    exact (root_none_iff p large value).1 none available
  cases found : root p value with
  | none => contradiction
  | some answer =>
      have spec := root_some_spec p large value answer found
      have canonical := canonical_square_root_of_solution p value candidate square smaller
      have same := Option.some.inj (spec.symm.trans canonical)
      have values := congrArg ZMod.val same
      rw [ZMod.val_natCast, Nat.mod_eq_of_lt (root_sound p large value answer found).2.1] at values
      exact congrArg some values

open Cryptopals.ConcreteCurve

private local instance : Fact (Nat.Prime 233970423115425145524320034830162017933) :=
  ⟨Cryptopals.PrattField.published_field_prime_literal⟩

noncomputable def pointFromX (x : Nat) : Option ((curve 11279326).Point) := by
  classical
  let coordinate : F := x
  let value : F := coordinate ^ 3 - 95051 * coordinate + 11279326
  exact (root 233970423115425145524320034830162017933 value).bind fun ordinate =>
    if onCurve : (curve 11279326).Equation coordinate (ordinate : F) then
      some (.some coordinate (ordinate : F) ((curve 11279326).equation_iff_nonsingular.mp onCurve))
    else none

theorem point_lift_eq (x : Nat) : pointFromX x = canonicalPointFromX x := by
  classical
  let value : F := (x : F) ^ 3 - 95051 * (x : F) + 11279326
  have roots := root_field_spec 233970423115425145524320034830162017933 (by decide) value
  unfold pointFromX canonicalPointFromX
  dsimp only
  rw [← roots]
  simp only [Option.bind_map]
  rfl

theorem point_lift_of_canonical_root (x : Nat) (ordinate : F)
    (square : ordinate * ordinate = (x : F) ^ 3 - 95051 * (x : F) + 11279326)
    (smaller : ordinate.val ≤ (-ordinate).val)
    (onCurve : (curve 11279326).Equation (x : F) ordinate) :
    pointFromX x = some (.some (x : F) ordinate ((curve 11279326).equation_iff_nonsingular.mp onCurve)) := by
  rw [point_lift_eq]
  exact canonical_point_from_x_of_square x ordinate square smaller onCurve

end Cryptopals.CanonicalRootSource
