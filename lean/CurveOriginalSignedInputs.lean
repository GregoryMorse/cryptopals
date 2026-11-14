import CurveOriginalFinitePrices

set_option autoImplicit false
set_option Elab.async false

/-! Raw signed classical inputs derive their proof-height from p,a,b.
Canonical coefficients give the genuine field-bit specialization of that
same executed report; no changed curve or sampled transcript is used. -/
namespace Cryptopals.CurveOriginalSignedInputs

def input (host elementary oddOnly : Bool) (p : Nat) (a b : Int) :
    SchoofCheckedCounterWork.Input p (SEAObservationCurveEntry.height p a b) where
  csharp := host
  elementary := elementary
  oddOnly := oddOnly
  a := a
  b := b
  within := Nat.size_le.mp (SEAObservationCurveEntry.height_bounds p a b).1
  aBound := (SEAObservationCurveEntry.height_bounds p a b).2.1
  bBound := (SEAObservationCurveEntry.height_bounds p a b).2.2

def price (host elementary oddOnly : Bool) (p : Nat) (a b : Int) (rounds cap : Nat) : Nat :=
  CurveOriginalFinitePrices.classicalPrice host elementary oddOnly p (SEAObservationCurveEntry.height p a b) rounds cap

theorem canonical_bits (p : Nat) (value : Int) (canonical : 0 ≤ value ∧ value < p) : value.natAbs.size ≤ p.size :=
  SchoofCrtStepWork.canonical_bits value p p.size canonical (Nat.le_refl _)

theorem canonical_height (p : Nat) (a b : Int) (ac : 0 ≤ a ∧ a < p) (bc : 0 ≤ b ∧ b < p) :
    SEAObservationCurveEntry.height p a b=p.size+4 := by
  have aa := canonical_bits p a ac
  have bb := canonical_bits p b bc
  unfold SEAObservationCurveEntry.height
  omega

theorem canonical_price (host elementary oddOnly : Bool) (p : Nat) (a b : Int) (rounds cap : Nat)
    (ac : 0 ≤ a ∧ a < p) (bc : 0 ≤ b ∧ b < p) :
    price host elementary oddOnly p a b rounds cap=
      CurveOriginalFinitePrices.classicalPrice host elementary oddOnly p (p.size+4) rounds cap := by
  unfold price
  rw [canonical_height p a b ac bc]

variable {p : Nat} [Fact (Nat.Prime p)]

noncomputable def compute (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335) : SchoofOriginalGeneratedEntry.Report :=
  SchoofOriginalGeneratedEntry.compute (input host elementary oddOnly p a b) supported rounds cap tables

theorem complete_cost (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3)) :
    (compute host elementary oddOnly a b rounds cap tables supported).work+
      (compute host elementary oddOnly a b rounds cap tables supported).retained ≤
      price host elementary oddOnly p a b rounds cap :=
  CurveOriginalFinitePrices.classical_complete_cost (input host elementary oddOnly p a b) supported rounds cap tables wordWidth

theorem order_with_price (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (accepted : (SchoofClassicalAdmissionWork.compute host p a b rounds cap tables).accepted=true) :
    (compute host elementary oddOnly a b rounds cap tables supported).result=some (Nat.card
      (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) ∧
    (compute host elementary oddOnly a b rounds cap tables supported).work+
      (compute host elementary oddOnly a b rounds cap tables supported).retained ≤
      price host elementary oddOnly p a b rounds cap :=
  CurveOriginalFinitePrices.classical_order_with_price (input host elementary oddOnly p a b) supported rounds cap tables wordWidth accepted

theorem canonical_complete_cost (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (ac : 0 ≤ a ∧ a < p) (bc : 0 ≤ b ∧ b < p) :
    (compute host elementary oddOnly a b rounds cap tables supported).work+
      (compute host elementary oddOnly a b rounds cap tables supported).retained ≤
      CurveOriginalFinitePrices.classicalPrice host elementary oddOnly p (p.size+4) rounds cap := by
  have bounded := complete_cost host elementary oddOnly a b rounds cap tables supported wordWidth
  rw [canonical_price host elementary oddOnly p a b rounds cap ac bc] at bounded
  exact bounded

theorem canonical_order_with_price (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335)
    (wordWidth : ∀ round index, (tables round index).length=SEAEntrySamplerWork.width (p-3))
    (accepted : (SchoofClassicalAdmissionWork.compute host p a b rounds cap tables).accepted=true)
    (ac : 0 ≤ a ∧ a < p) (bc : 0 ≤ b ∧ b < p) :
    (compute host elementary oddOnly a b rounds cap tables supported).result=some (Nat.card
      (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) ∧
    (compute host elementary oddOnly a b rounds cap tables supported).work+
      (compute host elementary oddOnly a b rounds cap tables supported).retained ≤
      CurveOriginalFinitePrices.classicalPrice host elementary oddOnly p (p.size+4) rounds cap :=
  ⟨(order_with_price host elementary oddOnly a b rounds cap tables supported wordWidth accepted).1,
    canonical_complete_cost host elementary oddOnly a b rounds cap tables supported wordWidth ac bc⟩

theorem rejected_no_core (host elementary oddOnly : Bool) (a b : Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : host=true → p.size ≤ 33550335)
    (rejected : (SchoofClassicalAdmissionWork.compute host p a b rounds cap tables).accepted=false) :
    (compute host elementary oddOnly a b rounds cap tables supported).core=none ∧
      (compute host elementary oddOnly a b rounds cap tables supported).result=none ∧
      (compute host elementary oddOnly a b rounds cap tables supported).retained=0 ∧
      (compute host elementary oddOnly a b rounds cap tables supported).work=
        (SchoofClassicalAdmissionWork.compute host p a b rounds cap tables).work+1 :=
  SchoofOriginalGeneratedEntry.rejected_no_core (input host elementary oddOnly p a b) supported rounds cap tables rejected

end Cryptopals.CurveOriginalSignedInputs
