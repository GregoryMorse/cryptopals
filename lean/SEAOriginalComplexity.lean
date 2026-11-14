import CurveArithmeticSeaEnvelope
import SEAComplexityInputSizes

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Complete arithmetic-model work and actual cardinality for the original
SEA entry, including failed fast attempts and deterministic completion.
No hypothesis says an Elkies/Atkin observation or matching attempt succeeds. -/
namespace Cryptopals.SEAOriginalComplexity

open CurveArithmeticPowerModel CurveArithmeticSizeProfile

def coefficient : Nat := CurveArithmeticSeaEnvelope.coefficient

def defaultCoefficient (verification rounds cap : Nat) : Nat :=
  coefficient*((verification+rounds+cap+5)+1)^29

def suppliedCoefficient (matching rawWidth settings : Nat) : Nat :=
  coefficient*((matching+rawWidth+settings+7)+1)^29

theorem degree_exact : CurveArithmeticSeaEnvelope.degree=29 := rfl

variable {p : Nat} [Fact (Nat.Prime p)]

theorem price_bound (host verified : Bool) (a b : Int) (raw : Option Int)
    (verification rounds cap : Nat) :
    CurveOriginalFinitePrices.seaPrice host verified p a b raw verification rounds cap ≤
      coefficient*(radius p a b raw verification rounds cap+1)^29 := by
  simpa only [coefficient,degree_exact] using
    CurveArithmeticSeaEnvelope.original_price_bound host verified p a b raw verification rounds cap

theorem unshifted_price_bound (host verified : Bool) (a b : Int) (raw : Option Int)
    (verification rounds cap : Nat) :
    CurveOriginalFinitePrices.seaPrice host verified p a b raw verification rounds cap ≤
      (coefficient*2^29)*(radius p a b raw verification rounds cap)^29 :=
  unshifted_bound _ _ _ _ (price_bound host verified a b raw verification rounds cap)
    (radius_positive (original p a b raw verification rounds cap))

noncomputable def work (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) : Nat :=
  let report := SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables
  report.work+report.retained

theorem work_bound (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) :
    work (p := p) input raw rounds cap tables ≤
      coefficient*(radius p input.a input.b raw input.verification rounds cap+1)^29 :=
  (CurveOriginalFinitePrices.sea_complete_cost input raw rounds cap tables wordWidth supported).trans
    (price_bound input.csharp input.verifyObservations input.a input.b raw input.verification rounds cap)

theorem order_and_work (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (accepted : (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).accepted=true)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) :
    (∃ value, (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap tables).result=.ok value ∧
      value.1=(Nat.card (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int)) ∧
    work (p := p) input raw rounds cap tables ≤
      coefficient*(radius p input.a input.b raw input.verification rounds cap+1)^29 :=
  ⟨(CurveOriginalFinitePrices.sea_order_with_price input raw rounds cap tables wordWidth accepted supported).1,
    work_bound input raw rounds cap tables wordWidth supported⟩

theorem canonical_default_price_bound (host verified : Bool) (a b : Int)
    (verification rounds cap v r c : Nat)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size)
    (checks : verification ≤ v) (admission : rounds ≤ r) (sampler : cap ≤ c) :
    CurveOriginalFinitePrices.seaPrice host verified p a b none verification rounds cap ≤
      defaultCoefficient v r c*(p.size+1)^58 :=
  CurveArithmeticSubstitutionModel.rebase _ _ _ coefficient (v+r+c+5) 29 2
    (price_bound host verified a b none verification rounds cap)
    (SEAComplexityInputSizes.canonical_default_radius_bound p a b verification rounds cap v r c
      left right checks admission sampler)

theorem canonical_supplied_price_bound (host verified : Bool) (a b value : Int)
    (verification rounds cap matching rawWidth settings exponent : Nat)
    (positive : 1 ≤ exponent)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size)
    (effective : value.toNat ≤ matching*(p.size+1)^exponent)
    (raw : value.natAbs.size ≤ rawWidth*(p.size+1)^exponent)
    (settingsBound : verification+rounds+cap ≤ settings*(p.size+1)^exponent) :
    CurveOriginalFinitePrices.seaPrice host verified p a b (some value) verification rounds cap ≤
      suppliedCoefficient matching rawWidth settings*(p.size+1)^(exponent*29) :=
  CurveArithmeticSubstitutionModel.rebase _ _ _ coefficient (matching+rawWidth+settings+7) 29 exponent
    (price_bound host verified a b (some value) verification rounds cap)
    (SEAComplexityInputSizes.canonical_supplied_radius_bound p a b value verification rounds cap
      matching rawWidth settings exponent positive left right effective raw settingsBound)

theorem canonical_default_work_bound (input : SEAOriginalGeneratedEntry.Input)
    (rounds cap v r c : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (supported : CurveCounterEntryDomains.Supported input.csharp p none)
    (left : input.a.natAbs.size ≤ p.size) (right : input.b.natAbs.size ≤ p.size)
    (checks : input.verification ≤ v) (admission : rounds ≤ r) (sampler : cap ≤ c) :
    work (p := p) input none rounds cap tables ≤ defaultCoefficient v r c*(p.size+1)^58 :=
  (CurveOriginalFinitePrices.sea_complete_cost input none rounds cap tables wordWidth supported).trans
    (canonical_default_price_bound input.csharp input.verifyObservations input.a input.b
      input.verification rounds cap v r c left right checks admission sampler)

theorem canonical_supplied_work_bound (input : SEAOriginalGeneratedEntry.Input) (value : Int)
    (rounds cap matching rawWidth settings exponent : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (supported : CurveCounterEntryDomains.Supported input.csharp p (some value))
    (positive : 1 ≤ exponent)
    (left : input.a.natAbs.size ≤ p.size) (right : input.b.natAbs.size ≤ p.size)
    (effective : value.toNat ≤ matching*(p.size+1)^exponent)
    (raw : value.natAbs.size ≤ rawWidth*(p.size+1)^exponent)
    (settingsBound : input.verification+rounds+cap ≤ settings*(p.size+1)^exponent) :
    work (p := p) input (some value) rounds cap tables ≤
      suppliedCoefficient matching rawWidth settings*(p.size+1)^(exponent*29) :=
  (CurveOriginalFinitePrices.sea_complete_cost input (some value) rounds cap tables wordWidth supported).trans
    (canonical_supplied_price_bound input.csharp input.verifyObservations input.a input.b value
      input.verification rounds cap matching rawWidth settings exponent positive left right effective raw settingsBound)

end Cryptopals.SEAOriginalComplexity
