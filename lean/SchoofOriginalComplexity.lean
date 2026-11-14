import CurveArithmeticClassicalEnvelope

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Complete classical work and cardinality for the actual original entry.
The majorant retains raw signed heights and public settings. Only the
canonical-width specialization removes those coefficient coordinates;
fixed settings are explicit in every field-width asymptotic. -/
namespace Cryptopals.SchoofOriginalComplexity

open CurveArithmeticPowerModel CurveArithmeticSizeProfile

def coefficient : Nat := CurveArithmeticClassicalEnvelope.certificate.coefficient

def radius (p : Nat) (a b : Int) (rounds cap : Nat) : Nat :=
  classicalRadius p (SEAObservationCurveEntry.height p a b) rounds cap

def canonicalCoefficient (rounds cap : Nat) : Nat := coefficient*(rounds+cap+6)^14

theorem degree_exact : CurveArithmeticClassicalEnvelope.certificate.degree = 14 := rfl

theorem radius_positive (p : Nat) (a b : Int) (rounds cap : Nat) : 1 ≤ radius p a b rounds cap := by
  unfold radius classicalRadius
  omega

theorem price_bound (host elementary oddOnly : Bool) (p : Nat) (a b : Int) (rounds cap : Nat) :
    CurveOriginalSignedInputs.price host elementary oddOnly p a b rounds cap ≤
      coefficient*(radius p a b rounds cap+1)^14 := by
  simpa only [coefficient,radius,degree_exact] using
    CurveArithmeticClassicalEnvelope.original_signed_price_bound host elementary oddOnly p a b rounds cap

theorem unshifted_price_bound (host elementary oddOnly : Bool) (p : Nat) (a b : Int) (rounds cap : Nat) :
    CurveOriginalSignedInputs.price host elementary oddOnly p a b rounds cap ≤
      (coefficient*2^14)*(radius p a b rounds cap)^14 :=
  unshifted_bound _ _ _ _ (price_bound host elementary oddOnly p a b rounds cap)
    (radius_positive p a b rounds cap)

theorem canonical_radius (p : Nat) (a b : Int) (rounds cap : Nat)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size) :
    radius p a b rounds cap+1 = 2*p.size+rounds+cap+6 := by
  unfold radius
  rw [CurveArithmeticOriginalSizeProfile.source_height,
    signed_height_canonical p a b left right]
  unfold classicalRadius
  omega

theorem canonical_base_bound (p : Nat) (a b : Int) (rounds cap : Nat)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size) :
    radius p a b rounds cap+1 ≤ (rounds+cap+6)*(p.size+1) := by
  rw [canonical_radius p a b rounds cap left right]
  have scaled := Nat.mul_le_mul_right p.size (show 2 ≤ rounds+cap+6 by omega)
  nlinarith

theorem canonical_price_bound (host elementary oddOnly : Bool) (p : Nat) (a b : Int) (rounds cap : Nat)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size) :
    CurveOriginalSignedInputs.price host elementary oddOnly p a b rounds cap ≤
      canonicalCoefficient rounds cap*(p.size+1)^14 := by
  calc
    _ ≤ coefficient*(radius p a b rounds cap+1)^14 := price_bound host elementary oddOnly p a b rounds cap
    _ ≤ coefficient*((rounds+cap+6)*(p.size+1))^14 :=
      Nat.mul_le_mul_left _ (Nat.pow_le_pow_left (canonical_base_bound p a b rounds cap left right) 14)
    _ = _ := by simp only [canonicalCoefficient,mul_pow,Nat.mul_assoc]

theorem price_family_isBigO (host elementary oddOnly : Nat → Bool) (field : Nat → Nat)
    (left right : Nat → Int) (rounds cap : Nat → Nat) (a d : Nat)
    (growth : ∀ n, Bounded (radius (field n) (left n) (right n) (rounds n) (cap n)) n a d) :
    (fun n : Nat => (CurveOriginalSignedInputs.price (host n) (elementary n) (oddOnly n)
      (field n) (left n) (right n) (rounds n) (cap n) : ℝ)) =O[Filter.atTop]
      (fun n => ((n+1 : Nat) : ℝ)^(d*14)) := by
  apply CurveArithmeticPowerModel.isBigO _ (coefficient*(a+1)^14) (d*14)
  intro n
  exact CurveArithmeticSubstitutionModel.rebase _ _ _ coefficient a 14 d
    (price_bound (host n) (elementary n) (oddOnly n) (field n) (left n) (right n) (rounds n) (cap n)) (growth n)

variable {p : Nat} [Fact (Nat.Prime p)]

noncomputable def work (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335) : Nat :=
  let report := CurveOriginalSignedInputs.compute (p := p) host elementary oddOnly a b rounds cap tables supported
  report.work+report.retained

theorem work_bound (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p-3)) :
    work host elementary oddOnly a b rounds cap tables supported ≤
      coefficient*(radius p a b rounds cap+1)^14 :=
  (CurveOriginalSignedInputs.complete_cost host elementary oddOnly a b rounds cap tables supported wordWidth).trans
    (price_bound host elementary oddOnly p a b rounds cap)

theorem unshifted_work_bound (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p-3)) :
    work host elementary oddOnly a b rounds cap tables supported ≤
      (coefficient*2^14)*(radius p a b rounds cap)^14 :=
  unshifted_bound _ _ _ _ (work_bound host elementary oddOnly a b rounds cap tables supported wordWidth)
    (radius_positive p a b rounds cap)

theorem order_and_work (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p-3))
    (accepted : (SchoofClassicalAdmissionWork.compute host p a b rounds cap tables).accepted=true) :
    (CurveOriginalSignedInputs.compute host elementary oddOnly a b rounds cap tables supported).result =
      some (Nat.card (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) ∧
    work host elementary oddOnly a b rounds cap tables supported ≤
      coefficient*(radius p a b rounds cap+1)^14 :=
  ⟨(CurveOriginalSignedInputs.order_with_price host elementary oddOnly a b rounds cap tables supported wordWidth accepted).1,
    work_bound host elementary oddOnly a b rounds cap tables supported wordWidth⟩

theorem canonical_work_bound (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p-3))
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size) :
    work host elementary oddOnly a b rounds cap tables supported ≤
      canonicalCoefficient rounds cap*(p.size+1)^14 :=
  (CurveOriginalSignedInputs.complete_cost host elementary oddOnly a b rounds cap tables supported wordWidth).trans
    (canonical_price_bound host elementary oddOnly p a b rounds cap left right)

theorem canonical_order_and_work (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p-3))
    (accepted : (SchoofClassicalAdmissionWork.compute host p a b rounds cap tables).accepted=true)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size) :
    (CurveOriginalSignedInputs.compute host elementary oddOnly a b rounds cap tables supported).result =
      some (Nat.card (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) ∧
    work host elementary oddOnly a b rounds cap tables supported ≤
      canonicalCoefficient rounds cap*(p.size+1)^14 :=
  ⟨(order_and_work host elementary oddOnly a b rounds cap tables supported wordWidth accepted).1,
    canonical_work_bound host elementary oddOnly a b rounds cap tables supported wordWidth left right⟩

theorem canonical_residue_order_and_work (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (p-3))
    (accepted : (SchoofClassicalAdmissionWork.compute host p a b rounds cap tables).accepted=true)
    (left : 0 ≤ a ∧ a < p) (right : 0 ≤ b ∧ b < p) :
    (CurveOriginalSignedInputs.compute host elementary oddOnly a b rounds cap tables supported).result =
      some (Nat.card (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) ∧
    work host elementary oddOnly a b rounds cap tables supported ≤
      canonicalCoefficient rounds cap*(p.size+1)^14 :=
  canonical_order_and_work host elementary oddOnly a b rounds cap tables supported wordWidth accepted
    (CurveOriginalSignedInputs.canonical_bits p a left) (CurveOriginalSignedInputs.canonical_bits p b right)

end Cryptopals.SchoofOriginalComplexity
