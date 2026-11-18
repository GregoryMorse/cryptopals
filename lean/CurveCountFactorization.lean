import CurveCountReadout59
import CurveOrderFactorization

set_option autoImplicit false
set_option Elab.async false

/-! Compose the two completed prime-field cardinality routines with exact
bounded factorization of the curve order and its paired order. -/
namespace Cryptopals.CurveCountFactorization

open CurveOrderFactorization (Report attach report)
open QuadraticTwistCount (shortCurve)
open SchoofCheckedCounterWork (Input)

variable {p height : Nat} [Fact (Nat.Prime p)]

def Correct (limit : Nat) (d : ZMod p) (a b : Int) (returned : Option Report) : Prop :=
  let main := Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point
  let paired := Nat.card (shortCurve ((a : ZMod p) * d ^ 2) ((b : ZMod p) * d ^ 3)).Point
  let exactReport := report limit main paired
  returned = some exactReport ∧
    BoundedTrialPrimePowers.Correct limit 2 main exactReport.mainFactors ∧
    BoundedTrialPrimePowers.Correct limit 2 paired exactReport.pairedFactors ∧
    exactReport.mainFactors.tested + exactReport.pairedFactors.tested ≤ 2 * (limit - 1)

private theorem from_exact_count (limit : Nat) (d : ZMod p) (a b : Int)
    (valid : SchoofCurveGuardWork.accepts p a b = true) (nonsquare : quadraticChar (ZMod p) d = -1)
    (count : Option Int)
    (exactCount : count = some (Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point : Int)) :
    Correct limit d a b (attach limit p count) := by
  let := SchoofCurveGuardWork.accepted_isElliptic p a b valid
  have nonzero : d ≠ 0 := by
    intro zero
    rw [zero, quadraticChar_zero] at nonsquare
    omega
  have odd : ringChar (ZMod p) ≠ 2 := by
    have large := (SchoofCurveGuardWork.accepted_conditions p a b valid).1
    rw [ZMod.ringChar_zmod_n]
    omega
  simpa only [Correct, ZMod.card] using
    CurveOrderFactorization.attach_curve_count d (a : ZMod p) (b : ZMod p)
      odd nonsquare nonzero limit count exactCount

noncomputable def schoof (input : Input p height) (supported : SchoofOriginalGeneratedEntry.Supported input)
    (rounds cap limit : Nat) (tables : SEAEntryPrimalityWork.Tables) : Option Report :=
  attach limit p (CurveCountReadout59.classical input supported rounds cap tables).result

theorem schoof_correct (input : Input p height) (supported : SchoofOriginalGeneratedEntry.Supported input)
    (rounds cap limit : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (valid : SchoofCurveGuardWork.accepts p input.a input.b = true)
    (d : ZMod p) (nonsquare : quadraticChar (ZMod p) d = -1) :
    Correct limit d input.a input.b (schoof input supported rounds cap limit tables) :=
  from_exact_count limit d input.a input.b valid nonsquare _
    (CurveCountReadout59.classical_result input supported rounds cap tables valid)

noncomputable def sea (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw)
    (rounds cap limit : Nat) (tables : SEAEntryPrimalityWork.Tables) : Option Report :=
  attach limit p (CurveCountReadout59.sea input raw supported rounds cap tables).result

theorem sea_correct (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (supported : CurveCounterEntryDomains.Supported input.csharp p raw)
    (rounds cap limit : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (valid : SchoofCurveGuardWork.accepts p input.a input.b = true)
    (d : ZMod p) (nonsquare : quadraticChar (ZMod p) d = -1) :
    Correct limit d input.a input.b (sea input raw supported rounds cap limit tables) :=
  from_exact_count limit d input.a input.b valid nonsquare _
    (CurveCountReadout59.sea_result input raw supported rounds cap tables valid)

end Cryptopals.CurveCountFactorization
