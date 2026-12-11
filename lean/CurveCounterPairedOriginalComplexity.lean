import SchoofComplexityFamilies
import SEAComplexityFamilies
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! The two original counter entries are run on the same prime-field curve.
Their admission and sampler-shape premises remain explicit. This joins their
already established whole-entry costs, including SEA's deterministic fallback;
it makes no faster Elkies-prime heuristic or native-runtime claim. -/
namespace Cryptopals.CurveCounterPairedOriginalComplexity

structure Family where
  schoof : SchoofComplexityFamilies.Family
  sea : SEAComplexityFamilies.Family
  sameModulus : ∀ n, sea.modulus n = schoof.modulus n
  sameA : ∀ n, (sea.input n).a = schoof.left n
  sameB : ∀ n, (sea.input n).b = schoof.right n

private noncomputable def curveCardinality
    (p : Nat) (prime : Nat.Prime p) (a b : Int) : Int :=
  letI : Fact (Nat.Prime p) := ⟨prime⟩
  (Nat.card (QuadraticTwistCount.shortCurve
    (a : ZMod p) (b : ZMod p)).Point : Int)

private theorem curve_cardinality_congr {p q : Nat}
    (hp : Nat.Prime p) (hq : Nat.Prime q)
    (same : p = q) (a b : Int) :
    curveCardinality p hp a b = curveCardinality q hq a b := by
  cases same
  rfl

noncomputable def work (family : Family) (n : Nat) : Nat :=
  SchoofComplexityFamilies.work family.schoof n +
    SEAComplexityFamilies.work family.sea n

def finiteCoefficient : Nat :=
  SchoofOriginalComplexity.coefficient + SEAOriginalComplexity.coefficient

def canonicalCoefficient (schoofRounds schoofCap seaChecks seaRounds seaCap : Nat) : Nat :=
  SchoofOriginalComplexity.canonicalCoefficient schoofRounds schoofCap +
    SEAOriginalComplexity.defaultCoefficient seaChecks seaRounds seaCap

def suppliedCoefficient (schoofRounds schoofCap matching rawWidth settings : Nat) : Nat :=
  SchoofOriginalComplexity.canonicalCoefficient schoofRounds schoofCap +
    SEAOriginalComplexity.suppliedCoefficient matching rawWidth settings

theorem same_cardinality (family : Family) (n : Nat) :
    SchoofComplexityFamilies.cardinality family.schoof n =
      SEAComplexityFamilies.cardinality family.sea n := by
  change curveCardinality (family.schoof.modulus n)
      (family.schoof.prime n) (family.schoof.left n)
      (family.schoof.right n) =
    curveCardinality (family.sea.modulus n)
      (family.sea.prime n) (family.sea.input n).a
      (family.sea.input n).b
  rw [family.sameA n, family.sameB n]
  exact curve_cardinality_congr (family.schoof.prime n)
    (family.sea.prime n) (family.sameModulus n).symm
    (family.schoof.left n) (family.schoof.right n)

theorem joint_order_and_finite_work (family : Family) (n : Nat)
    (schoofAccepted : SchoofComplexityFamilies.Admitted family.schoof n)
    (seaAccepted : SEAComplexityFamilies.Admitted family.sea n) :
    (SchoofComplexityFamilies.report family.schoof n).result =
        some (SchoofComplexityFamilies.cardinality family.schoof n) ∧
      (∃ value,
        (SEAComplexityFamilies.report family.sea n).result = .ok value ∧
          value.1 = SchoofComplexityFamilies.cardinality family.schoof n) ∧
      work family n ≤
        SchoofOriginalComplexity.coefficient *
          (SchoofComplexityFamilies.radius family.schoof n + 1)^14 +
        SEAOriginalComplexity.coefficient *
          (SEAComplexityFamilies.radius family.sea n + 1)^29 := by
  obtain ⟨schoofResult, schoofCost⟩ :=
    SchoofComplexityFamilies.order_and_work family.schoof n schoofAccepted
  obtain ⟨⟨value, seaResult, seaValue⟩, seaCost⟩ :=
    SEAComplexityFamilies.order_and_work family.sea n seaAccepted
  refine ⟨schoofResult, ⟨value, seaResult, ?_⟩, ?_⟩
  · exact seaValue.trans (same_cardinality family n).symm
  · exact Nat.add_le_add schoofCost seaCost

theorem canonical_default_work_bound (family : Family)
    (schoofRounds schoofCap seaChecks seaRounds seaCap : Nat)
    (schoofLeft : ∀ n,
      (family.schoof.left n).natAbs.size ≤ (family.schoof.modulus n).size)
    (schoofRight : ∀ n,
      (family.schoof.right n).natAbs.size ≤ (family.schoof.modulus n).size)
    (schoofRoundsBound : ∀ n, family.schoof.rounds n ≤ schoofRounds)
    (schoofCapBound : ∀ n, family.schoof.cap n ≤ schoofCap)
    (seaDefault : ∀ n, family.sea.raw n = none)
    (seaLeft : ∀ n,
      (family.sea.input n).a.natAbs.size ≤ (family.sea.modulus n).size)
    (seaRight : ∀ n,
      (family.sea.input n).b.natAbs.size ≤ (family.sea.modulus n).size)
    (seaChecksBound : ∀ n, (family.sea.input n).verification ≤ seaChecks)
    (seaRoundsBound : ∀ n, family.sea.rounds n ≤ seaRounds)
    (seaCapBound : ∀ n, family.sea.cap n ≤ seaCap)
    (n : Nat) :
    work family n ≤
      canonicalCoefficient schoofRounds schoofCap seaChecks seaRounds seaCap *
        ((family.schoof.modulus n).size + 1)^58 := by
  have schoofBound :=
    SchoofComplexityFamilies.canonical_work_bound family.schoof
      schoofRounds schoofCap schoofLeft schoofRight
      schoofRoundsBound schoofCapBound n
  have seaBound :=
    SEAComplexityFamilies.canonical_default_work_bound family.sea
      seaChecks seaRounds seaCap seaDefault seaLeft seaRight
      seaChecksBound seaRoundsBound seaCapBound n
  rw [family.sameModulus n] at seaBound
  have powerBound :
      ((family.schoof.modulus n).size + 1)^14 ≤
        ((family.schoof.modulus n).size + 1)^58 :=
    Nat.pow_le_pow_right (by omega) (by decide)
  calc
    work family n ≤
        SchoofOriginalComplexity.canonicalCoefficient
          schoofRounds schoofCap *
            ((family.schoof.modulus n).size + 1)^14 +
        SEAOriginalComplexity.defaultCoefficient
          seaChecks seaRounds seaCap *
            ((family.schoof.modulus n).size + 1)^58 :=
      Nat.add_le_add schoofBound seaBound
    _ ≤ SchoofOriginalComplexity.canonicalCoefficient
          schoofRounds schoofCap *
            ((family.schoof.modulus n).size + 1)^58 +
        SEAOriginalComplexity.defaultCoefficient
          seaChecks seaRounds seaCap *
            ((family.schoof.modulus n).size + 1)^58 :=
      Nat.add_le_add_right
        (Nat.mul_le_mul_left _ powerBound) _
    _ = _ := by simp only [canonicalCoefficient, Nat.add_mul]

theorem canonical_default_order_and_asymptotic (family : Family)
    (schoofRounds schoofCap seaChecks seaRounds seaCap : Nat)
    (schoofLeft : ∀ n,
      (family.schoof.left n).natAbs.size ≤ (family.schoof.modulus n).size)
    (schoofRight : ∀ n,
      (family.schoof.right n).natAbs.size ≤ (family.schoof.modulus n).size)
    (schoofRoundsBound : ∀ n, family.schoof.rounds n ≤ schoofRounds)
    (schoofCapBound : ∀ n, family.schoof.cap n ≤ schoofCap)
    (seaDefault : ∀ n, family.sea.raw n = none)
    (seaLeft : ∀ n,
      (family.sea.input n).a.natAbs.size ≤ (family.sea.modulus n).size)
    (seaRight : ∀ n,
      (family.sea.input n).b.natAbs.size ≤ (family.sea.modulus n).size)
    (seaChecksBound : ∀ n, (family.sea.input n).verification ≤ seaChecks)
    (seaRoundsBound : ∀ n, family.sea.rounds n ≤ seaRounds)
    (seaCapBound : ∀ n, family.sea.cap n ≤ seaCap)
    (schoofAccepted : ∀ n, SchoofComplexityFamilies.Admitted family.schoof n)
    (seaAccepted : ∀ n, SEAComplexityFamilies.Admitted family.sea n) :
    (∀ n,
      (SchoofComplexityFamilies.report family.schoof n).result =
        some (SchoofComplexityFamilies.cardinality family.schoof n) ∧
      ∃ value,
        (SEAComplexityFamilies.report family.sea n).result = .ok value ∧
          value.1 = SchoofComplexityFamilies.cardinality family.schoof n) ∧
    (fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => ((family.schoof.modulus n).size : ℝ)^58) := by
  constructor
  · intro n
    have result := joint_order_and_finite_work family n
      (schoofAccepted n) (seaAccepted n)
    exact ⟨result.1, result.2.1⟩
  · apply Cryptopals.CurveArithmeticSizeAsymptotics.unshifted
      (work family) (fun n => (family.schoof.modulus n).size)
      (canonicalCoefficient schoofRounds schoofCap
        seaChecks seaRounds seaCap) 58
    · exact canonical_default_work_bound family
        schoofRounds schoofCap seaChecks seaRounds seaCap
        schoofLeft schoofRight schoofRoundsBound schoofCapBound
        seaDefault seaLeft seaRight seaChecksBound seaRoundsBound
        seaCapBound
    · exact Filter.Eventually.of_forall
        (SchoofComplexityFamilies.field_width_positive family.schoof)

theorem canonical_supplied_work_bound (family : Family)
    (values : Nat → Int)
    (schoofRounds schoofCap matching rawWidth settings exponent : Nat)
    (positive : 1 ≤ exponent)
    (schoofLeft : ∀ n,
      (family.schoof.left n).natAbs.size ≤ (family.schoof.modulus n).size)
    (schoofRight : ∀ n,
      (family.schoof.right n).natAbs.size ≤ (family.schoof.modulus n).size)
    (schoofRoundsBound : ∀ n, family.schoof.rounds n ≤ schoofRounds)
    (schoofCapBound : ∀ n, family.schoof.cap n ≤ schoofCap)
    (seaSupplied : ∀ n, family.sea.raw n = some (values n))
    (seaLeft : ∀ n,
      (family.sea.input n).a.natAbs.size ≤ (family.sea.modulus n).size)
    (seaRight : ∀ n,
      (family.sea.input n).b.natAbs.size ≤ (family.sea.modulus n).size)
    (effective : ∀ n,
      (values n).toNat ≤ matching * ((family.sea.modulus n).size + 1)^exponent)
    (raw : ∀ n,
      (values n).natAbs.size ≤ rawWidth *
        ((family.sea.modulus n).size + 1)^exponent)
    (settingsBound : ∀ n,
      (family.sea.input n).verification + family.sea.rounds n +
        family.sea.cap n ≤ settings *
          ((family.sea.modulus n).size + 1)^exponent)
    (n : Nat) :
    work family n ≤
      suppliedCoefficient schoofRounds schoofCap matching rawWidth settings *
        ((family.schoof.modulus n).size + 1)^(exponent * 29) := by
  have schoofBound :=
    SchoofComplexityFamilies.canonical_work_bound family.schoof
      schoofRounds schoofCap schoofLeft schoofRight
      schoofRoundsBound schoofCapBound n
  have seaBound :=
    SEAComplexityFamilies.canonical_supplied_work_bound family.sea
      values matching rawWidth settings exponent positive seaSupplied
      seaLeft seaRight effective raw settingsBound n
  rw [family.sameModulus n] at seaBound
  have powerBound :
      ((family.schoof.modulus n).size + 1)^14 ≤
        ((family.schoof.modulus n).size + 1)^(exponent * 29) :=
    Nat.pow_le_pow_right (by omega) (by omega)
  calc
    work family n ≤
        SchoofOriginalComplexity.canonicalCoefficient
          schoofRounds schoofCap *
            ((family.schoof.modulus n).size + 1)^14 +
        SEAOriginalComplexity.suppliedCoefficient
          matching rawWidth settings *
            ((family.schoof.modulus n).size + 1)^(exponent * 29) :=
      Nat.add_le_add schoofBound seaBound
    _ ≤ SchoofOriginalComplexity.canonicalCoefficient
          schoofRounds schoofCap *
            ((family.schoof.modulus n).size + 1)^(exponent * 29) +
        SEAOriginalComplexity.suppliedCoefficient
          matching rawWidth settings *
            ((family.schoof.modulus n).size + 1)^(exponent * 29) :=
      Nat.add_le_add_right
        (Nat.mul_le_mul_left _ powerBound) _
    _ = _ := by simp only [suppliedCoefficient, Nat.add_mul]

theorem canonical_supplied_order_and_asymptotic (family : Family)
    (values : Nat → Int)
    (schoofRounds schoofCap matching rawWidth settings exponent : Nat)
    (positive : 1 ≤ exponent)
    (schoofLeft : ∀ n,
      (family.schoof.left n).natAbs.size ≤ (family.schoof.modulus n).size)
    (schoofRight : ∀ n,
      (family.schoof.right n).natAbs.size ≤ (family.schoof.modulus n).size)
    (schoofRoundsBound : ∀ n, family.schoof.rounds n ≤ schoofRounds)
    (schoofCapBound : ∀ n, family.schoof.cap n ≤ schoofCap)
    (seaSupplied : ∀ n, family.sea.raw n = some (values n))
    (seaLeft : ∀ n,
      (family.sea.input n).a.natAbs.size ≤ (family.sea.modulus n).size)
    (seaRight : ∀ n,
      (family.sea.input n).b.natAbs.size ≤ (family.sea.modulus n).size)
    (effective : ∀ n,
      (values n).toNat ≤ matching * ((family.sea.modulus n).size + 1)^exponent)
    (raw : ∀ n,
      (values n).natAbs.size ≤ rawWidth *
        ((family.sea.modulus n).size + 1)^exponent)
    (settingsBound : ∀ n,
      (family.sea.input n).verification + family.sea.rounds n +
        family.sea.cap n ≤ settings *
          ((family.sea.modulus n).size + 1)^exponent)
    (schoofAccepted : ∀ n, SchoofComplexityFamilies.Admitted family.schoof n)
    (seaAccepted : ∀ n, SEAComplexityFamilies.Admitted family.sea n) :
    (∀ n,
      (SchoofComplexityFamilies.report family.schoof n).result =
        some (SchoofComplexityFamilies.cardinality family.schoof n) ∧
      ∃ value,
        (SEAComplexityFamilies.report family.sea n).result = .ok value ∧
          value.1 = SchoofComplexityFamilies.cardinality family.schoof n) ∧
    (fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => ((family.schoof.modulus n).size : ℝ)^(exponent * 29)) := by
  constructor
  · intro n
    have result := joint_order_and_finite_work family n
      (schoofAccepted n) (seaAccepted n)
    exact ⟨result.1, result.2.1⟩
  · apply Cryptopals.CurveArithmeticSizeAsymptotics.unshifted
      (work family) (fun n => (family.schoof.modulus n).size)
      (suppliedCoefficient schoofRounds schoofCap
        matching rawWidth settings) (exponent * 29)
    · exact canonical_supplied_work_bound family values
        schoofRounds schoofCap matching rawWidth settings exponent
        positive schoofLeft schoofRight schoofRoundsBound
        schoofCapBound seaSupplied seaLeft seaRight effective raw
        settingsBound
    · exact Filter.Eventually.of_forall
        (SchoofComplexityFamilies.field_width_positive family.schoof)

end Cryptopals.CurveCounterPairedOriginalComplexity
