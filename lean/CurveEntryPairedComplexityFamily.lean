import CurveEntryPairedContract
import CurveArithmeticSizeAsymptotics

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000
set_option linter.style.haveILetI false

/-! The finite paired source contract and its canonical complexity estimate
concern the very same two original-entry reports. Admission, prime fields,
sampler transcripts and the finite independent-draw law remain explicit. -/
namespace Cryptopals.CurveEntryPairedComplexityFamily

structure Family where
  modulus : Nat → Nat
  prime : ∀ n, Nat.Prime (modulus n)
  input : ∀ n, CurveEntryPairedContract.Input (modulus n)
  rounds : Nat → Nat
  cap : Nat → Nat
  bytes : ∀ n, CurveEntryPairedContract.DrawPair (modulus n) (rounds n) (cap n)

noncomputable def work (family : Family) (n : Nat) : Nat := by
  letI : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  exact CurveEntryPairedContract.combinedWork
    (family.input n) (family.rounds n) (family.cap n) (family.bytes n)

noncomputable def failureCount (family : Family) (n : Nat) : Nat := by
  letI : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  exact (CurveEntryPairedContract.badReports
    (family.input n) (family.rounds n) (family.cap n)).card

def sourceCount (family : Family) (n : Nat) : Nat :=
  Fintype.card (CurveEntryPairedContract.DrawPair
    (family.modulus n) (family.rounds n) (family.cap n))

def canonicalCoefficient (checks rounds cap : Nat) : Nat :=
  SchoofOriginalComplexity.canonicalCoefficient rounds cap +
    SEAOriginalComplexity.defaultCoefficient checks rounds cap

theorem canonical_default_work_bound (family : Family)
    (checks rounds cap : Nat)
    (defaultMatching : ∀ n, (family.input n).matching = none)
    (left : ∀ n,
      ((family.input n).sea.a).natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n,
      ((family.input n).sea.b).natAbs.size ≤ (family.modulus n).size)
    (checksBound : ∀ n, (family.input n).sea.verification ≤ checks)
    (roundsBound : ∀ n, family.rounds n ≤ rounds)
    (capBound : ∀ n, family.cap n ≤ cap)
    (n : Nat) :
    work family n ≤ canonicalCoefficient checks rounds cap *
      ((family.modulus n).size + 1)^58 := by
  haveI : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  exact CurveEntryPairedContract.canonical_default_work_bound
    (family.input n) (family.rounds n) (family.cap n)
    checks rounds cap (family.bytes n)
    (defaultMatching n) (left n) (right n)
    (checksBound n) (roundsBound n) (capBound n)

theorem canonical_default_isBigO (family : Family)
    (checks rounds cap : Nat)
    (defaultMatching : ∀ n, (family.input n).matching = none)
    (left : ∀ n,
      ((family.input n).sea.a).natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n,
      ((family.input n).sea.b).natAbs.size ≤ (family.modulus n).size)
    (checksBound : ∀ n, (family.input n).sea.verification ≤ checks)
    (roundsBound : ∀ n, family.rounds n ≤ rounds)
    (capBound : ∀ n, family.cap n ≤ cap) :
    (fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => ((family.modulus n).size : ℝ)^58) := by
  apply CurveArithmeticSizeAsymptotics.unshifted
    (work family) (fun n => (family.modulus n).size)
    (canonicalCoefficient checks rounds cap) 58
  · exact canonical_default_work_bound family checks rounds cap
      defaultMatching left right checksBound roundsBound capBound
  · exact Filter.Eventually.of_forall
      (fun n => Nat.size_pos.mpr (family.prime n).pos)

theorem joint_failure_128 (family : Family)
    (positive : ∀ n, 0 < family.rounds n)
    (roundBound : ∀ n, family.rounds n ≤ 256)
    (sampleBudget : ∀ n, 137 ≤ family.cap n)
    (schoofCurve : ∀ n,
      SchoofCurveGuardWork.accepts (family.modulus n)
        (family.input n).sea.a (family.input n).sea.b = true)
    (seaCurve : ∀ n,
      (SEAObservationCurveEntry.compute (family.input n).sea.csharp
        (family.modulus n) (family.input n).sea.a
        (family.input n).sea.b).accepted = true)
    (matching : ∀ n,
      0 ≤ SEAObservationEntryWork.matchingValue
        (family.modulus n) (family.input n).matching)
    (n : Nat) :
    failureCount family n * 2^128 ≤ sourceCount family n := by
  haveI : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  exact CurveEntryPairedContract.joint_order_128
    (family.input n) (family.rounds n) (family.cap n)
    (positive n) (roundBound n) (sampleBudget n)
    (schoofCurve n) (seaCurve n) (matching n)

theorem default_matching_nonnegative (family : Family)
    (defaultMatching : ∀ n, (family.input n).matching = none)
    (n : Nat) :
    0 ≤ SEAObservationEntryWork.matchingValue
      (family.modulus n) (family.input n).matching := by
  simp only [SEAObservationEntryWork.matchingValue, defaultMatching n,
    Option.getD_none]
  positivity

theorem canonical_default_work_and_failure (family : Family)
    (checks rounds cap : Nat)
    (defaultMatching : ∀ n, (family.input n).matching = none)
    (left : ∀ n,
      ((family.input n).sea.a).natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n,
      ((family.input n).sea.b).natAbs.size ≤ (family.modulus n).size)
    (checksBound : ∀ n, (family.input n).sea.verification ≤ checks)
    (roundsBound : ∀ n, family.rounds n ≤ rounds)
    (capBound : ∀ n, family.cap n ≤ cap)
    (positive : ∀ n, 0 < family.rounds n)
    (roundBudget : ∀ n, family.rounds n ≤ 256)
    (sampleBudget : ∀ n, 137 ≤ family.cap n)
    (schoofCurve : ∀ n,
      SchoofCurveGuardWork.accepts (family.modulus n)
        (family.input n).sea.a (family.input n).sea.b = true)
    (seaCurve : ∀ n,
      (SEAObservationCurveEntry.compute (family.input n).sea.csharp
        (family.modulus n) (family.input n).sea.a
        (family.input n).sea.b).accepted = true) :
    ((fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => ((family.modulus n).size : ℝ)^58)) ∧
    (∀ n, failureCount family n * 2^128 ≤ sourceCount family n) := by
  exact ⟨canonical_default_isBigO family checks rounds cap
      defaultMatching left right checksBound roundsBound capBound,
    joint_failure_128 family positive roundBudget sampleBudget
      schoofCurve seaCurve
      (default_matching_nonnegative family defaultMatching)⟩

end Cryptopals.CurveEntryPairedComplexityFamily
