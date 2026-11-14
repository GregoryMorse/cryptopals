import SEAOriginalComplexity
import CurveArithmeticSizeAsymptotics

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Uniform asymptotics for families of the actual original SEA report.
The family supplies original inputs, never a successful output or fee.
Cardinality and cost concern the same report, with admission explicit. -/
namespace Cryptopals.SEAComplexityFamilies

open SEAOriginalComplexity

structure Family where
  modulus : Nat → Nat
  prime : ∀ n, Nat.Prime (modulus n)
  input : Nat → SEAOriginalGeneratedEntry.Input
  raw : Nat → Option Int
  rounds : Nat → Nat
  cap : Nat → Nat
  tables : Nat → SEAEntryPrimalityWork.Tables
  supported : ∀ n, CurveCounterEntryDomains.Supported (input n).csharp (modulus n) (raw n)
  wordWidth : ∀ n round index,
    (tables n round index).length=SEAEntrySamplerWork.width (modulus n-3)

noncomputable def report (family : Family) (n : Nat) : SEAControllerGeneratedEntry.Report :=
  letI : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  SEAOriginalGeneratedEntry.compute (p := family.modulus n) (family.input n) (family.raw n)
    (family.rounds n) (family.cap n) (family.tables n)

noncomputable def work (family : Family) (n : Nat) : Nat :=
  (report family n).work+(report family n).retained

def radius (family : Family) (n : Nat) : Nat :=
  CurveArithmeticSizeProfile.radius (family.modulus n) (family.input n).a (family.input n).b
    (family.raw n) (family.input n).verification (family.rounds n) (family.cap n)

noncomputable def cardinality (family : Family) (n : Nat) : Int :=
  letI : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  (Nat.card (QuadraticTwistCount.shortCurve
    ((family.input n).a : ZMod (family.modulus n)) ((family.input n).b : ZMod (family.modulus n))).Point : Int)

noncomputable def Correct (family : Family) (n : Nat) : Prop :=
  ∃ value, (report family n).result=.ok value ∧ value.1=cardinality family n

def Admitted (family : Family) (n : Nat) : Prop :=
  (SEAObservationEntryWork.compute (family.input n).csharp (family.modulus n)
    (family.input n).a (family.input n).b (family.raw n)
    (family.rounds n) (family.cap n) (family.tables n)).accepted=true

theorem work_bound (family : Family) (n : Nat) :
    work family n ≤ coefficient*(radius family n+1)^29 := by
  have : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  exact SEAOriginalComplexity.work_bound (p := family.modulus n) (family.input n) (family.raw n)
    (family.rounds n) (family.cap n) (family.tables n) (family.wordWidth n) (family.supported n)

theorem order_and_work (family : Family) (n : Nat) (accepted : Admitted family n) :
    Correct family n ∧ work family n ≤ coefficient*(radius family n+1)^29 := by
  have : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  exact SEAOriginalComplexity.order_and_work (p := family.modulus n) (family.input n) (family.raw n)
    (family.rounds n) (family.cap n) (family.tables n) (family.wordWidth n) accepted (family.supported n)

theorem signed_isBigO (family : Family) :
    (fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => (radius family n : ℝ)^29) := by
  apply CurveArithmeticSizeAsymptotics.unshifted _ _ coefficient 29 (work_bound family)
  exact Filter.Eventually.of_forall (fun n => CurveArithmeticSizeProfile.radius_positive _)

theorem signed_order_and_asymptotic (family : Family) (accepted : ∀ n, Admitted family n) :
    (∀ n, Correct family n) ∧
      (fun n => (work family n : ℝ)) =O[Filter.atTop]
        (fun n => (radius family n : ℝ)^29) :=
  ⟨fun n => (order_and_work family n (accepted n)).1, signed_isBigO family⟩

theorem original_growth_isBigO (family : Family) (a d : Nat)
    (growth : ∀ n, CurveArithmeticPowerModel.Bounded (radius family n) n a d) :
    (fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => ((n+1 : Nat) : ℝ)^(d*29)) := by
  apply CurveArithmeticPowerModel.isBigO _ (coefficient*(a+1)^29) (d*29)
  intro n
  exact CurveArithmeticSubstitutionModel.rebase _ _ _ coefficient a 29 d
    (work_bound family n) (growth n)

theorem field_width_positive (family : Family) (n : Nat) : 1 ≤ (family.modulus n).size :=
  Nat.size_pos.mpr (family.prime n).pos

theorem canonical_default_work_bound (family : Family) (v r c : Nat)
    (default : ∀ n, family.raw n=none)
    (left : ∀ n, (family.input n).a.natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n, (family.input n).b.natAbs.size ≤ (family.modulus n).size)
    (checks : ∀ n, (family.input n).verification ≤ v)
    (admission : ∀ n, family.rounds n ≤ r) (sampler : ∀ n, family.cap n ≤ c) (n : Nat) :
    work family n ≤ defaultCoefficient v r c*((family.modulus n).size+1)^58 := by
  have : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  change SEAOriginalComplexity.work (p := family.modulus n) (family.input n) (family.raw n)
    (family.rounds n) (family.cap n) (family.tables n) ≤ _
  have supported := family.supported n
  rw [default n] at supported ⊢
  exact SEAOriginalComplexity.canonical_default_work_bound (p := family.modulus n) (family.input n)
    (family.rounds n) (family.cap n) v r c (family.tables n) (family.wordWidth n) supported
    (left n) (right n) (checks n) (admission n) (sampler n)

theorem canonical_default_isBigO (family : Family) (v r c : Nat)
    (default : ∀ n, family.raw n=none)
    (left : ∀ n, (family.input n).a.natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n, (family.input n).b.natAbs.size ≤ (family.modulus n).size)
    (checks : ∀ n, (family.input n).verification ≤ v)
    (admission : ∀ n, family.rounds n ≤ r) (sampler : ∀ n, family.cap n ≤ c) :
    (fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => ((family.modulus n).size : ℝ)^58) :=
  CurveArithmeticSizeAsymptotics.unshifted _ _ (defaultCoefficient v r c) 58
    (canonical_default_work_bound family v r c default left right checks admission sampler)
    (Filter.Eventually.of_forall (field_width_positive family))

theorem canonical_default_order_and_asymptotic (family : Family) (v r c : Nat)
    (default : ∀ n, family.raw n=none)
    (left : ∀ n, (family.input n).a.natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n, (family.input n).b.natAbs.size ≤ (family.modulus n).size)
    (checks : ∀ n, (family.input n).verification ≤ v)
    (admission : ∀ n, family.rounds n ≤ r) (sampler : ∀ n, family.cap n ≤ c)
    (accepted : ∀ n, Admitted family n) :
    (∀ n, Correct family n) ∧
      (fun n => (work family n : ℝ)) =O[Filter.atTop]
        (fun n => ((family.modulus n).size : ℝ)^58) :=
  ⟨fun n => (order_and_work family n (accepted n)).1,
    canonical_default_isBigO family v r c default left right checks admission sampler⟩

theorem canonical_supplied_work_bound (family : Family) (values : Nat → Int)
    (matching rawWidth settings exponent : Nat) (positive : 1 ≤ exponent)
    (supplied : ∀ n, family.raw n=some (values n))
    (left : ∀ n, (family.input n).a.natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n, (family.input n).b.natAbs.size ≤ (family.modulus n).size)
    (effective : ∀ n, (values n).toNat ≤ matching*((family.modulus n).size+1)^exponent)
    (raw : ∀ n, (values n).natAbs.size ≤ rawWidth*((family.modulus n).size+1)^exponent)
    (settingsBound : ∀ n, (family.input n).verification+family.rounds n+family.cap n ≤
      settings*((family.modulus n).size+1)^exponent) (n : Nat) :
    work family n ≤ suppliedCoefficient matching rawWidth settings*((family.modulus n).size+1)^(exponent*29) := by
  have : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  change SEAOriginalComplexity.work (p := family.modulus n) (family.input n) (family.raw n)
    (family.rounds n) (family.cap n) (family.tables n) ≤ _
  have supported := family.supported n
  rw [supplied n] at supported ⊢
  exact SEAOriginalComplexity.canonical_supplied_work_bound (p := family.modulus n) (family.input n) (values n)
    (family.rounds n) (family.cap n) matching rawWidth settings exponent (family.tables n)
    (family.wordWidth n) supported positive (left n) (right n) (effective n) (raw n) (settingsBound n)

theorem canonical_supplied_isBigO (family : Family) (values : Nat → Int)
    (matching rawWidth settings exponent : Nat) (positive : 1 ≤ exponent)
    (supplied : ∀ n, family.raw n=some (values n))
    (left : ∀ n, (family.input n).a.natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n, (family.input n).b.natAbs.size ≤ (family.modulus n).size)
    (effective : ∀ n, (values n).toNat ≤ matching*((family.modulus n).size+1)^exponent)
    (raw : ∀ n, (values n).natAbs.size ≤ rawWidth*((family.modulus n).size+1)^exponent)
    (settingsBound : ∀ n, (family.input n).verification+family.rounds n+family.cap n ≤
      settings*((family.modulus n).size+1)^exponent) :
    (fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => ((family.modulus n).size : ℝ)^(exponent*29)) :=
  CurveArithmeticSizeAsymptotics.unshifted _ _ (suppliedCoefficient matching rawWidth settings) (exponent*29)
    (canonical_supplied_work_bound family values matching rawWidth settings exponent positive
      supplied left right effective raw settingsBound)
    (Filter.Eventually.of_forall (field_width_positive family))

theorem canonical_supplied_order_and_asymptotic (family : Family) (values : Nat → Int)
    (matching rawWidth settings exponent : Nat) (positive : 1 ≤ exponent)
    (supplied : ∀ n, family.raw n=some (values n))
    (left : ∀ n, (family.input n).a.natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n, (family.input n).b.natAbs.size ≤ (family.modulus n).size)
    (effective : ∀ n, (values n).toNat ≤ matching*((family.modulus n).size+1)^exponent)
    (raw : ∀ n, (values n).natAbs.size ≤ rawWidth*((family.modulus n).size+1)^exponent)
    (settingsBound : ∀ n, (family.input n).verification+family.rounds n+family.cap n ≤
      settings*((family.modulus n).size+1)^exponent)
    (accepted : ∀ n, Admitted family n) :
    (∀ n, Correct family n) ∧
      (fun n => (work family n : ℝ)) =O[Filter.atTop]
        (fun n => ((family.modulus n).size : ℝ)^(exponent*29)) :=
  ⟨fun n => (order_and_work family n (accepted n)).1,
    canonical_supplied_isBigO family values matching rawWidth settings exponent positive
      supplied left right effective raw settingsBound⟩

end Cryptopals.SEAComplexityFamilies
