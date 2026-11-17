import CurveCountReadout59

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CurveCountFailure59
open CurveCountReadout59

variable {p : Nat} [Fact (Nat.Prime p)]

def wholeBadEvent {Choice : Type} (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) (rounds cap : Nat)
    (sources : Choice → SEAEntryPrimalityWork.Tables × SEAEntryPrimalityWork.Tables) : Set Choice :=
  {choice | (classical (seaFallbackInput input) (sea_supported input raw supported) rounds cap (sources choice).1).result ≠
      some (Nat.card (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) ∨
    (sea input raw supported rounds cap (sources choice).2).result ≠
      some (Nat.card (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int)}

omit [Fact (Nat.Prime p)] in
theorem admission_from_original (a b : Int) (large : 5 ≤ p)
    (smooth : SchoofCurveGuardWork.discriminant a b % (p : Int) ≠ 0) :
    SchoofCurveGuardWork.accepts p a b = true := by
  simp only [SchoofCurveGuardWork.accepts, show ¬p < 5 by omega, ite_false, decide_eq_true_eq]
  exact smooth

/-- Both wrong counts and absent counts are impossible on the admitted domain,
including every finite sampler transcript and every configured retry budget. -/
theorem whole_failure_empty {Choice : Type} (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) (rounds cap : Nat)
    (sources : Choice → SEAEntryPrimalityWork.Tables × SEAEntryPrimalityWork.Tables)
    (large : 5 ≤ p) (smooth : SchoofCurveGuardWork.discriminant input.a input.b % (p : Int) ≠ 0) :
    wholeBadEvent input raw supported rounds cap sources = ∅ := by
  have valid := admission_from_original input.a input.b large smooth
  ext choice
  have first : (classical (seaFallbackInput input) (sea_supported input raw supported)
      rounds cap (sources choice).1).result = some (Nat.card
        (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int) :=
    classical_result (seaFallbackInput input) (sea_supported input raw supported) rounds cap (sources choice).1 valid
  have second := sea_result input raw supported rounds cap (sources choice).2 valid
  simp only [wholeBadEvent, Set.mem_ofPred_eq, first, second, ne_eq, not_true_eq_false, or_self, Set.mem_empty_iff_false]

theorem both_manual_routes (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw) (rounds cap : Nat)
    (left right : SEAEntryPrimalityWork.Tables) (large : 5 ≤ p)
    (smooth : SchoofCurveGuardWork.discriminant input.a input.b % (p : Int) ≠ 0) :
    (classical (seaFallbackInput input) (sea_supported input raw supported) rounds cap left).result =
      (sea input raw supported rounds cap right).result := by
  have valid := admission_from_original input.a input.b large smooth
  rw [classical_result _ _ _ _ _ valid, sea_result _ _ _ _ _ _ valid]
  rfl

end Cryptopals.CurveCountFailure59
