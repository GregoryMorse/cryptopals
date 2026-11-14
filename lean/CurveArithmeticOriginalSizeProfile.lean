import CurveArithmeticSizeProfile
import CurveCanonicalSeaPrices

set_option autoImplicit false
set_option Elab.async false

/-! The declared multivariate profile is connected definitionally to the
actual original entry inputs, including the raw/default matching policy.
No successful admission or measured intermediate data supplies a size. -/
namespace Cryptopals.CurveArithmeticOriginalSizeProfile

open CurveArithmeticSizeProfile

theorem source_height (p : Nat) (a b : Int) : SEAObservationCurveEntry.height p a b = signedHeight p a b := rfl

theorem source_matching_value (p : Nat) (raw : Option Int) :
    SEAObservationEntryWork.matchingValue p raw = matchingValue p raw := rfl

theorem source_effective_matching (p : Nat) [Fact (Nat.Prime p)] (raw : Option Int) :
    SEAControllerOriginalEntry.limit (p := p) raw = (matchingValue p raw).toNat := rfl

theorem entry_bounds (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (raw : Option Int)
    (verification rounds cap : Nat) :
    p.size ≤ radius p a b raw verification rounds cap ∧
    SEAObservationCurveEntry.height p a b ≤ radius p a b raw verification rounds cap ∧
    verification ≤ radius p a b raw verification rounds cap ∧
    SEAControllerOriginalEntry.limit (p := p) raw ≤ radius p a b raw verification rounds cap ∧
    rawWidth raw ≤ radius p a b raw verification rounds cap ∧
    rounds ≤ radius p a b raw verification rounds cap ∧
    cap ≤ radius p a b raw verification rounds cap :=
  original_fields p a b raw verification rounds cap

theorem source_coefficients (p : Nat) (a b : Int) (raw : Option Int) (verification rounds cap : Nat) :
    a.natAbs.size ≤ radius p a b raw verification rounds cap ∧
    b.natAbs.size ≤ radius p a b raw verification rounds cap :=
  coefficient_widths p a b raw verification rounds cap

theorem canonical_source_profile (p : Nat) (a b : Int) (verification rounds cap : Nat)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size) :
    radius p a b none verification rounds cap ≤ (verification+rounds+cap+5)*(p.size+1)^2 :=
  canonical_default_polynomial p a b verification rounds cap left right

theorem classical_source_profile (p : Nat) (a b : Int) (rounds cap : Nat) :
    p.size ≤ classicalRadius p (SEAObservationCurveEntry.height p a b) rounds cap ∧
    SEAObservationCurveEntry.height p a b ≤ classicalRadius p (SEAObservationCurveEntry.height p a b) rounds cap ∧
    rounds ≤ classicalRadius p (SEAObservationCurveEntry.height p a b) rounds cap ∧
    cap ≤ classicalRadius p (SEAObservationCurveEntry.height p a b) rounds cap :=
  classical_fields p (SEAObservationCurveEntry.height p a b) rounds cap

end Cryptopals.CurveArithmeticOriginalSizeProfile
