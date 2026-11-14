import SchoofOriginalComplexity
import CurveArithmeticSizeAsymptotics

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Families of actual original-entry executions. Input growth, primality,
sampler shape and admission are separate from the measured report. No
running-time hypothesis is passed to an asymptotic theorem. -/
namespace Cryptopals.SchoofComplexityFamilies

open SchoofOriginalComplexity

structure Family where
  modulus : Nat → Nat
  prime : ∀ n, Nat.Prime (modulus n)
  host : Nat → Bool
  elementary : Nat → Bool
  oddOnly : Nat → Bool
  left : Nat → Int
  right : Nat → Int
  rounds : Nat → Nat
  cap : Nat → Nat
  tables : Nat → SEAEntryPrimalityWork.Tables
  supported : ∀ n, host n=true → (modulus n).size ≤ 33550335
  wordWidth : ∀ n round index,
    (tables n round index).length=SEAEntrySamplerWork.width (modulus n-3)

noncomputable def report (family : Family) (n : Nat) : SchoofOriginalGeneratedEntry.Report :=
  letI : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  CurveOriginalSignedInputs.compute (p := family.modulus n)
    (family.host n) (family.elementary n) (family.oddOnly n)
    (family.left n) (family.right n) (family.rounds n) (family.cap n)
    (family.tables n) (family.supported n)

noncomputable def work (family : Family) (n : Nat) : Nat :=
  (report family n).work+(report family n).retained

def radius (family : Family) (n : Nat) : Nat :=
  SchoofOriginalComplexity.radius (family.modulus n) (family.left n) (family.right n)
    (family.rounds n) (family.cap n)

noncomputable def cardinality (family : Family) (n : Nat) : Int :=
  letI : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  (Nat.card (QuadraticTwistCount.shortCurve
    (family.left n : ZMod (family.modulus n)) (family.right n : ZMod (family.modulus n))).Point : Int)

def Admitted (family : Family) (n : Nat) : Prop :=
  (SchoofClassicalAdmissionWork.compute (family.host n) (family.modulus n)
    (family.left n) (family.right n) (family.rounds n) (family.cap n) (family.tables n)).accepted=true

theorem work_bound (family : Family) (n : Nat) :
    work family n ≤ coefficient*(radius family n+1)^14 := by
  have : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  exact SchoofOriginalComplexity.work_bound (p := family.modulus n) (family.host n) (family.elementary n)
    (family.oddOnly n) (family.left n) (family.right n) (family.rounds n) (family.cap n)
    (family.tables n) (family.supported n) (family.wordWidth n)

theorem order_and_work (family : Family) (n : Nat) (accepted : Admitted family n) :
    (report family n).result=some (cardinality family n) ∧
      work family n ≤ coefficient*(radius family n+1)^14 := by
  have : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  exact SchoofOriginalComplexity.order_and_work (p := family.modulus n) (family.host n) (family.elementary n)
    (family.oddOnly n) (family.left n) (family.right n) (family.rounds n) (family.cap n)
    (family.tables n) (family.supported n) (family.wordWidth n) accepted

theorem signed_shifted_isBigO (family : Family) :
    (fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => ((radius family n+1 : Nat) : ℝ)^14) :=
  CurveArithmeticSizeAsymptotics.shifted _ _ coefficient 14 (work_bound family)

theorem signed_isBigO (family : Family) :
    (fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => (radius family n : ℝ)^14) := by
  apply CurveArithmeticSizeAsymptotics.unshifted _ _ coefficient 14 (work_bound family)
  exact Filter.Eventually.of_forall (fun n => SchoofOriginalComplexity.radius_positive _ _ _ _ _)

theorem signed_order_and_asymptotic (family : Family) (accepted : ∀ n, Admitted family n) :
    (∀ n, (report family n).result=some (cardinality family n)) ∧
      (fun n => (work family n : ℝ)) =O[Filter.atTop]
        (fun n => (radius family n : ℝ)^14) :=
  ⟨fun n => (order_and_work family n (accepted n)).1, signed_isBigO family⟩

theorem original_growth_isBigO (family : Family) (a d : Nat)
    (growth : ∀ n, CurveArithmeticPowerModel.Bounded (radius family n) n a d) :
    (fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => ((n+1 : Nat) : ℝ)^(d*14)) := by
  apply CurveArithmeticPowerModel.isBigO _ (coefficient*(a+1)^14) (d*14)
  intro n
  exact CurveArithmeticSubstitutionModel.rebase _ _ _ coefficient a 14 d
    (work_bound family n) (growth n)

theorem canonical_coefficient_mono (rounds cap r c : Nat)
    (roundsBound : rounds ≤ r) (capBound : cap ≤ c) :
    canonicalCoefficient rounds cap ≤ canonicalCoefficient r c := by
  have base : rounds+cap+6 ≤ r+c+6 := by omega
  exact Nat.mul_le_mul_left coefficient (Nat.pow_le_pow_left base 14)

theorem canonical_work_bound (family : Family) (r c : Nat)
    (left : ∀ n, (family.left n).natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n, (family.right n).natAbs.size ≤ (family.modulus n).size)
    (roundsBound : ∀ n, family.rounds n ≤ r) (capBound : ∀ n, family.cap n ≤ c) (n : Nat) :
    work family n ≤ canonicalCoefficient r c*((family.modulus n).size+1)^14 := by
  have : Fact (Nat.Prime (family.modulus n)) := ⟨family.prime n⟩
  exact (SchoofOriginalComplexity.canonical_work_bound (p := family.modulus n) (family.host n) (family.elementary n)
    (family.oddOnly n) (family.left n) (family.right n) (family.rounds n) (family.cap n)
    (family.tables n) (family.supported n) (family.wordWidth n) (left n) (right n)).trans
      (Nat.mul_le_mul_right _ (canonical_coefficient_mono _ _ _ _ (roundsBound n) (capBound n)))

theorem field_width_positive (family : Family) (n : Nat) : 1 ≤ (family.modulus n).size :=
  Nat.size_pos.mpr (family.prime n).pos

theorem canonical_shifted_isBigO (family : Family) (r c : Nat)
    (left : ∀ n, (family.left n).natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n, (family.right n).natAbs.size ≤ (family.modulus n).size)
    (roundsBound : ∀ n, family.rounds n ≤ r) (capBound : ∀ n, family.cap n ≤ c) :
    (fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => (((family.modulus n).size+1 : Nat) : ℝ)^14) :=
  CurveArithmeticSizeAsymptotics.shifted _ _ (canonicalCoefficient r c) 14
    (canonical_work_bound family r c left right roundsBound capBound)

theorem canonical_isBigO (family : Family) (r c : Nat)
    (left : ∀ n, (family.left n).natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n, (family.right n).natAbs.size ≤ (family.modulus n).size)
    (roundsBound : ∀ n, family.rounds n ≤ r) (capBound : ∀ n, family.cap n ≤ c) :
    (fun n => (work family n : ℝ)) =O[Filter.atTop]
      (fun n => ((family.modulus n).size : ℝ)^14) :=
  CurveArithmeticSizeAsymptotics.unshifted _ _ (canonicalCoefficient r c) 14
    (canonical_work_bound family r c left right roundsBound capBound)
    (Filter.Eventually.of_forall (field_width_positive family))

theorem canonical_order_and_asymptotic (family : Family) (r c : Nat)
    (left : ∀ n, (family.left n).natAbs.size ≤ (family.modulus n).size)
    (right : ∀ n, (family.right n).natAbs.size ≤ (family.modulus n).size)
    (roundsBound : ∀ n, family.rounds n ≤ r) (capBound : ∀ n, family.cap n ≤ c)
    (accepted : ∀ n, Admitted family n) :
    (∀ n, (report family n).result=some (cardinality family n)) ∧
      (fun n => (work family n : ℝ)) =O[Filter.atTop]
        (fun n => ((family.modulus n).size : ℝ)^14) :=
  ⟨fun n => (order_and_work family n (accepted n)).1,
    canonical_isBigO family r c left right roundsBound capBound⟩

end Cryptopals.SchoofComplexityFamilies
