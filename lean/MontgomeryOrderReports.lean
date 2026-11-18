import CurveCountFactorization
import MontgomeryShortGroup

set_option autoImplicit false
set_option Elab.async false

/-! The completed point counters accept canonical coefficients of the
translated model. Their reports are exact on the original point groups. -/
namespace Cryptopals.MontgomeryOrderReports

open MontgomeryLadder (curve)
open MontgomeryShortGroup (scaledMontgomery shortModel base_model discriminant_preserved point_cardinality)
open QuadraticTwistCount (shortCurve)
open QuadraticTwistLadder (shortA shortB)
open CurveOrderFactorization (Report report)

variable {p height : Nat} [Fact (Nat.Prime p)]

def coefficientA (c : ZMod p) : Int := (shortA c).val
def coefficientB (c : ZMod p) : Int := (shortB c).val

theorem coefficient_values (c : ZMod p) :
    (coefficientA c : ZMod p) = shortA c ∧ (coefficientB c : ZMod p) = shortB c := by
  constructor
  · simp only [coefficientA, Int.cast_natCast, ZMod.natCast_zmod_val]
  · simp only [coefficientB, Int.cast_natCast, ZMod.natCast_zmod_val]

private theorem short_base (c : ZMod p) : shortModel c 1 = shortCurve (shortA c) (shortB c) := by
  simp [shortModel]

theorem coefficient_discriminant (c : ZMod p) :
    (shortCurve (coefficientA c : ZMod p) (coefficientB c : ZMod p)).Δ = (curve (3 * c)).Δ := by
  rw [(coefficient_values c).1, (coefficient_values c).2, ← short_base c,
    discriminant_preserved, base_model]

theorem guard_iff (c : ZMod p) (large : 5 ≤ p) :
    SchoofCurveGuardWork.accepts p (coefficientA c) (coefficientB c) = true ↔ (curve (3 * c)).Δ ≠ 0 := by
  rw [← coefficient_discriminant c]
  constructor
  · intro accepted
    let := SchoofCurveGuardWork.accepted_isElliptic p _ _ accepted
    exact (WeierstrassCurve.isUnit_Δ _).ne_zero
  · intro nonzero
    let : (shortCurve (coefficientA c : ZMod p) (coefficientB c : ZMod p)).IsElliptic :=
      ⟨isUnit_iff_ne_zero.mpr nonzero⟩
    exact SchoofCurveGuardWork.elliptic_accepted p large _ _

private theorem representative_height (x : ZMod p) (within : p < 2 ^ height) :
    (x.val : Int).natAbs.size ≤ height := by
  simpa only [Int.natAbs_natCast] using Nat.size_le.mpr (x.val_lt.trans within)

def schoofInput (c : ZMod p) (within : p < 2 ^ height) (csharp elementary oddOnly : Bool) :
    SchoofCheckedCounterWork.Input p height where
  csharp := csharp
  elementary := elementary
  oddOnly := oddOnly
  a := coefficientA c
  b := coefficientB c
  within := within
  aBound := representative_height (shortA c) within
  bBound := representative_height (shortB c) within

def seaInput (c : ZMod p) (options : SEAOriginalGeneratedEntry.Input) : SEAOriginalGeneratedEntry.Input :=
  { options with a := coefficientA c, b := coefficientB c }

theorem base_cardinality (c : ZMod p) :
    Nat.card (curve (3 * c)).Point = Nat.card (shortCurve (shortA c) (shortB c)).Point := by
  rw [← base_model c, point_cardinality, short_base]

def Correct (limit : Nat) (c d : ZMod p) (returned : Option Report) : Prop :=
  let main := Nat.card (curve (3 * c)).Point
  let paired := Nat.card (scaledMontgomery c d).Point
  let exact := report limit main paired
  returned = some exact ∧
    BoundedTrialPrimePowers.Correct limit 2 main exact.mainFactors ∧
    BoundedTrialPrimePowers.Correct limit 2 paired exact.pairedFactors ∧
    exact.mainFactors.tested + exact.pairedFactors.tested ≤ 2 * (limit - 1)

theorem correct_iff_short_report (limit : Nat) (c d : ZMod p) (returned : Option Report) :
    Correct limit c d returned ↔
      CurveCountFactorization.Correct limit d (coefficientA c) (coefficientB c) returned := by
  simp only [Correct, CurveCountFactorization.Correct, base_cardinality, point_cardinality,
    (coefficient_values c).1, (coefficient_values c).2]

theorem schoof_correct (c d : ZMod p) (within : p < 2 ^ height) (csharp elementary oddOnly : Bool)
    (supported : SchoofOriginalGeneratedEntry.Supported (schoofInput c within csharp elementary oddOnly))
    (rounds cap limit : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (large : 5 ≤ p) (smooth : (curve (3 * c)).Δ ≠ 0) (nonsquare : quadraticChar (ZMod p) d = -1) :
    Correct limit c d (CurveCountFactorization.schoof
      (schoofInput c within csharp elementary oddOnly) supported rounds cap limit tables) :=
  (correct_iff_short_report limit c d _).mpr (CurveCountFactorization.schoof_correct
    (schoofInput c within csharp elementary oddOnly) supported rounds cap limit tables
    ((guard_iff c large).mpr smooth) d nonsquare)

theorem sea_correct (c d : ZMod p) (options : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (supported : CurveCounterEntryDomains.Supported (seaInput c options).csharp p raw)
    (rounds cap limit : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (large : 5 ≤ p) (smooth : (curve (3 * c)).Δ ≠ 0) (nonsquare : quadraticChar (ZMod p) d = -1) :
    Correct limit c d (CurveCountFactorization.sea (seaInput c options) raw supported rounds cap limit tables) :=
  (correct_iff_short_report limit c d _).mpr (CurveCountFactorization.sea_correct
    (seaInput c options) raw supported rounds cap limit tables ((guard_iff c large).mpr smooth) d nonsquare)

end Cryptopals.MontgomeryOrderReports
