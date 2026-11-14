import CurveArithmeticClassicalEnvelope
import CurveArithmeticPreparationModel

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 4000000
set_option maxRecDepth 20000

/-! Uniform bounds for the actual original SEA static prices. The two
raw-limit cases receive independent closed witnesses before weakening
to a common envelope. Negative supplied limits retain their raw width;
the effective nonnegative limit is a separate original-input coordinate. -/
namespace Cryptopals.CurveArithmeticSeaEnvelope

open CurveArithmeticPowerModel CurveArithmeticExpressionRules CurveArithmeticSizeProfile

def defaultCertificate : Certificate (fun coefficient degree =>
    ∀ (host verified : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
      (verification rounds cap size : Nat),
      p.size ≤ size → a.natAbs.size ≤ size → b.natAbs.size ≤ size →
      p.size*p.size ≤ size → verification ≤ size → rounds ≤ size → cap ≤ size →
      Bounded (CurveOriginalFinitePrices.seaPrice host verified p a b none verification rounds cap)
        size coefficient degree) := by
  refine ⟨?coefficient, ?degree, ?bound⟩
  case bound =>
    intro host verified p prime a b verification rounds cap size field left right matching checks admission sampler
    arithmetic_bound sea_default_public_price

def suppliedCertificate : Certificate (fun coefficient degree =>
    ∀ (host verified : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b value : Int)
      (verification rounds cap size : Nat),
      p.size ≤ size → a.natAbs.size ≤ size → b.natAbs.size ≤ size →
      value.natAbs.size ≤ size → value.toNat ≤ size →
      verification ≤ size → rounds ≤ size → cap ≤ size →
      Bounded (CurveOriginalFinitePrices.seaPrice host verified p a b (some value) verification rounds cap)
        size coefficient degree) := by
  refine ⟨?coefficient, ?degree, ?bound⟩
  case bound =>
    intro host verified p prime a b value verification rounds cap size field left right raw matching checks admission sampler
    arithmetic_bound sea_supplied_public_price

def coefficient : Nat := max defaultCertificate.coefficient suppliedCertificate.coefficient
def degree : Nat := max defaultCertificate.degree suppliedCertificate.degree

theorem default_price_bound (host verified : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (verification rounds cap size : Nat) (field : p.size ≤ size)
    (left : a.natAbs.size ≤ size) (right : b.natAbs.size ≤ size)
    (matching : p.size*p.size ≤ size) (checks : verification ≤ size)
    (admission : rounds ≤ size) (sampler : cap ≤ size) :
    Bounded (CurveOriginalFinitePrices.seaPrice host verified p a b none verification rounds cap)
      size coefficient degree :=
  weaken _ _ _ _ _ _ (defaultCertificate.bound host verified p a b verification rounds cap size
    field left right matching checks admission sampler) (Nat.le_max_left _ _) (Nat.le_max_left _ _)

theorem supplied_price_bound (host verified : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b value : Int)
    (verification rounds cap size : Nat) (field : p.size ≤ size)
    (left : a.natAbs.size ≤ size) (right : b.natAbs.size ≤ size)
    (raw : value.natAbs.size ≤ size) (matching : value.toNat ≤ size) (checks : verification ≤ size)
    (admission : rounds ≤ size) (sampler : cap ≤ size) :
    Bounded (CurveOriginalFinitePrices.seaPrice host verified p a b (some value) verification rounds cap)
      size coefficient degree :=
  weaken _ _ _ _ _ _ (suppliedCertificate.bound host verified p a b value verification rounds cap size
    field left right raw matching checks admission sampler) (Nat.le_max_right _ _) (Nat.le_max_right _ _)

theorem original_price_bound (host verified : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (raw : Option Int) (verification rounds cap : Nat) :
    CurveOriginalFinitePrices.seaPrice host verified p a b raw verification rounds cap ≤
      coefficient*(radius p a b raw verification rounds cap+1)^degree := by
  have fields := CurveArithmeticOriginalSizeProfile.entry_bounds p a b raw verification rounds cap
  have coefficients := CurveArithmeticOriginalSizeProfile.source_coefficients p a b raw verification rounds cap
  cases raw with
  | none =>
      exact default_price_bound host verified p a b verification rounds cap _ fields.1
        coefficients.1 coefficients.2 fields.2.2.2.1 fields.2.2.1 fields.2.2.2.2.2.1 fields.2.2.2.2.2.2
  | some value =>
      exact supplied_price_bound host verified p a b value verification rounds cap _ fields.1
        coefficients.1 coefficients.2 fields.2.2.2.2.1 fields.2.2.2.1 fields.2.2.1
        fields.2.2.2.2.2.1 fields.2.2.2.2.2.2

theorem canonical_price_bound (host verified : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (raw : Option Int) (verification rounds cap : Nat) :
    CurveCanonicalSeaPrices.price p host verified raw verification rounds cap ≤
      coefficient*(radius p p p raw verification rounds cap+1)^degree :=
  original_price_bound host verified p p p raw verification rounds cap

end Cryptopals.CurveArithmeticSeaEnvelope
