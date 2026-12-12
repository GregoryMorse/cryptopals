import Fault66BoundedStageControl

set_option autoImplicit false
set_option Elab.async false

/-! A failed complete bounded scan has a first failed stage. The earlier
stages succeeded, which is needed when charging the failure to an actually
reached stage event. -/
namespace Cryptopals.Fault66FirstMissingStage

open Cryptopals.FaultOracle
open Cryptopals.Fault66BoundedStageControl

theorem first_missing_if_run_missing {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (remaining start : Nat)
    (missing : recoverStages points target observe remaining start = none) :
    ∃ index, start ≤ index ∧ index < start + remaining ∧
      (∀ earlier, start ≤ earlier → earlier < index →
        ∃ bit, scan (target earlier) (observe earlier)
          (points earlier) = some bit) ∧
      scan (target index) (observe index) (points index) = none := by
  induction remaining generalizing start with
  | zero => simp [recoverStages] at missing
  | succ previous ih =>
      cases first : scan (target start) (observe start)
          (points start) with
      | none =>
          refine ⟨start, le_refl _, by omega, ?_, first⟩
          intro earlier lower upper
          omega
      | some bit =>
          have tail : recoverStages points target observe previous
              (start + 1) = none := by
            cases result : recoverStages points target observe previous
                (start + 1) with
            | none => rfl
            | some bits => simp [recoverStages, first, result] at missing
          obtain ⟨index, lower, upper, prior, empty⟩ :=
            ih (start + 1) tail
          refine ⟨index, by omega, by omega, ?_, empty⟩
          intro earlier lowerEarlier upperEarlier
          by_cases same : earlier = start
          · exact ⟨bit, by simpa [same] using first⟩
          · exact prior earlier (by omega) upperEarlier

theorem wrong_or_missing_requires_first_empty_stage
    {G : Type} [AddCommGroup G] [DecidableEq G]
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (actual : Nat → Bool)
    (base publicPoint : G) (secret : Nat) (lastBit : Bool)
    (valid : ∀ stage point aimed,
      target stage point = some aimed → observe stage point = true →
        actual stage = !aimed)
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1 (expectedBits actual 123 0) +
      (if lastBit then 1 else 0))
    (bad : recoverScalar points target observe base publicPoint ≠ some secret) :
    ∃ stage, stage < 123 ∧
      (∀ earlier, earlier < stage →
        ∃ bit, scan (target earlier) (observe earlier)
          (points earlier) = some bit) ∧
      scan (target stage) (observe stage) (points stage) = none := by
  cases run : recoverStages points target observe 123 0 with
  | none =>
      obtain ⟨stage, _, upper, prior, empty⟩ :=
        first_missing_if_run_missing points target observe 123 0 run
      exact ⟨stage, by omega, (by
        intro earlier before
        exact prior earlier (by omega) before), empty⟩
  | some bits =>
      exact False.elim (bad (full_123_stage_result points target observe
        actual base publicPoint secret lastBit valid nonzero given encoded
        bits run))

end Cryptopals.Fault66FirstMissingStage
