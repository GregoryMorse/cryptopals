import P256ScalarGeometry
import P256ScalarIntegerBounds
import P256ScalarAbstractGroup

set_option autoImplicit false

/-! Local checks follow the two actual conditional copies. Discarded
arithmetic does not need a field/group interpretation. -/
namespace Cryptopals.P256ScalarStepDomain

open P256PointAlgebra (Point)
open P256ScalarAlgebra P256CarryFault P256ScalarGroupPrimitives

def signCheck (point : Point Nat) (sign : Nat) : Bool :=
  decide (sign % P256CarryLimb.radix = 0 ∨ point.y ≤ prime ∨ point.z % prime = 0)

def doublesCheck (point : Point Nat) (trace : Trace (Point Nat)) : Bool :=
  P256DoubleField.safeCheck point && P256DoubleField.safeCheck trace.d1 &&
    P256DoubleField.safeCheck trace.d2 && P256DoubleField.safeCheck trace.d3 && P256DoubleField.safeCheck trace.d4

def check (table : List (Point Nat)) (point : Point Nat) (magnitude sign zeroFlag : Nat) : Bool :=
  let trace := calculate (P256ScalarRaw.integers table) point magnitude sign zeroFlag
  if zeroFlag % P256SimdLane.laneRadix = 0 then signCheck trace.selected sign else
    doublesCheck point trace &&
      if magnitude % P256SimdLane.laneRadix = 0 then true else
        signCheck trace.selected sign && P256AddField.safeCheck trace.d5 trace.signed &&
          P256ScalarGeometry.domainCheck trace.d5 trace.signed

theorem sign_check_exact (point : Point Nat) (sign : Nat) : signCheck point sign = true ↔ SignDomain point sign := by
  simp only [signCheck, SignDomain, decide_eq_true_eq]

theorem raw_output (table : List (Point Nat)) (point : Point Nat) (magnitude sign zeroFlag : Nat) :
    (calculate (P256ScalarRaw.integers table) point magnitude sign zeroFlag).output =
      if zeroFlag % P256SimdLane.laneRadix = 0 then P256ScalarRaw.signedIntegers (P256ScalarSelection.rawSelect table magnitude) sign else
        if magnitude % P256SimdLane.laneRadix = 0 then
          (calculate (P256ScalarRaw.integers table) point magnitude sign zeroFlag).d5 else
          (calculate (P256ScalarRaw.integers table) point magnitude sign zeroFlag).added := by
  simp only [calculate, P256ScalarRaw.integers]

variable {F : Type*} [Field F] [DecidableEq F] [CharP F prime]

theorem five_doubles (b : F) (table : List (Point Nat))
    (tableBound : ∀ value ∈ table, P256TableRaw.IntegerBound value) (point : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (within : P256TableRaw.IntegerBound point)
    (magnitude sign zeroFlag : Nat)
    (checked : doublesCheck point (calculate (P256ScalarRaw.integers table) point magnitude sign zeroFlag) = true)
    (represents : Rep b point P) :
    Rep b (calculate (P256ScalarRaw.integers table) point magnitude sign zeroFlag).d5 (32 • P) := by
  let t := calculate (P256ScalarRaw.integers table) point magnitude sign zeroFlag
  simp only [doublesCheck, Bool.and_eq_true, P256DoubleField.safe_check_exact, and_assoc] at checked
  obtain ⟨safe0, safe1, safe2, safe3, safe4⟩ := checked
  have bounds := P256ScalarIntegerBounds.trace_bounds table tableBound point within magnitude sign zeroFlag
  have d1 : Rep b t.d1 (2 • P) := by simpa only [t, calculate, P256ScalarRaw.integers, two_nsmul] using double_group b point P within safe0 represents
  have d2 : Rep b t.d2 (4 • P) := by
    have result := double_group b t.d1 (2 • P) bounds.d1.2 safe1 d1
    simpa only [t, calculate, P256ScalarRaw.integers, ← add_nsmul, Nat.reduceAdd] using result
  have d3 : Rep b t.d3 (8 • P) := by
    have result := double_group b t.d2 (4 • P) bounds.d2.2 safe2 d2
    simpa only [t, calculate, P256ScalarRaw.integers, ← add_nsmul, Nat.reduceAdd] using result
  have d4 : Rep b t.d4 (16 • P) := by
    have result := double_group b t.d3 (8 • P) bounds.d3.2 safe3 d3
    simpa only [t, calculate, P256ScalarRaw.integers, ← add_nsmul, Nat.reduceAdd] using result
  have result := double_group b t.d4 (16 • P) bounds.d4.2 safe4 d4
  simpa only [t, calculate, P256ScalarRaw.integers, ← add_nsmul, Nat.reduceAdd] using result

theorem output_group (b : F) (table : List (Point Nat))
    (tableBound : ∀ value ∈ table, P256TableRaw.IntegerBound value)
    (point : Point Nat) (P Q : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.IntegerBound point) (magnitude sign zeroFlag : Nat)
    (checked : check table point magnitude sign zeroFlag = true)
    (represents : Rep b point P) (selected : Rep b (P256ScalarSelection.rawSelect table magnitude) Q) :
    Rep b (calculate (P256ScalarRaw.integers table) point magnitude sign zeroFlag).output
      (if zeroFlag % P256SimdLane.laneRadix = 0 then
        (if sign % P256CarryLimb.radix = 0 then Q else -Q) else
        if magnitude % P256SimdLane.laneRadix = 0 then 32 • P else
          32 • P + (if sign % P256CarryLimb.radix = 0 then Q else -Q)) := by
  let t := calculate (P256ScalarRaw.integers table) point magnitude sign zeroFlag
  have bounds := P256ScalarIntegerBounds.trace_bounds table tableBound point within magnitude sign zeroFlag
  rw [raw_output]
  by_cases zero : zeroFlag % P256SimdLane.laneRadix = 0
  · simp only [zero, ↓reduceIte]
    simp only [check, zero, ↓reduceIte] at checked
    exact signed_group b _ sign Q bounds.selected.2 ((sign_check_exact _ _).1 checked) selected
  · simp only [zero, ↓reduceIte]
    simp only [check, zero, ↓reduceIte, Bool.and_eq_true] at checked
    have doubled := five_doubles b table tableBound point P within magnitude sign zeroFlag checked.1 represents
    by_cases noMagnitude : magnitude % P256SimdLane.laneRadix = 0
    · simpa only [noMagnitude, ↓reduceIte] using doubled
    · simp only [noMagnitude, ↓reduceIte, Bool.and_eq_true] at checked ⊢
      have signed := signed_group b _ sign Q bounds.selected.2 ((sign_check_exact _ _).1 checked.2.1.1) selected
      exact P256ScalarGeometry.checked_add_group b t.d5 t.signed _ _ bounds.d5.2 bounds.signed.2
        ((P256AddField.safe_check_exact _ _).1 checked.2.1.2)
        ((P256ScalarGeometry.domain_check_exact _ _).1 checked.2.2) doubled signed

end Cryptopals.P256ScalarStepDomain
