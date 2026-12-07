import Fault66IndexedScan
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! The finite per-stage loop used by the bounded scalar-candidate hosts.
This is the deterministic control-flow layer: source distribution laws are
separate. -/
namespace Cryptopals.Fault66BoundedStageControl

open Cryptopals.FaultOracle

def recoverStages {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) : Nat → Nat → Option (List Bool)
  | 0, _ => some []
  | remaining + 1, stage =>
      match scan (target stage) (observe stage) (points stage) with
      | none => none
      | some bit =>
          (recoverStages points target observe remaining (stage + 1)).map
            (bit :: ·)

theorem recover_stages_sound {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (actual : Nat → Bool)
    (valid : ∀ stage point aimed,
      target stage point = some aimed → observe stage point = true →
        actual stage = !aimed)
    (remaining stage : Nat) (bits : List Bool)
    (run : recoverStages points target observe remaining stage = some bits) :
    bits = expectedBits actual remaining stage := by
  induction remaining generalizing stage bits with
  | zero =>
      simpa [recoverStages, expectedBits] using run.symm
  | succ previous ih =>
      cases first : scan (target stage) (observe stage) (points stage) with
      | none => simp [recoverStages, first] at run
      | some bit =>
          cases tail : recoverStages points target observe previous
              (stage + 1) with
          | none => simp [recoverStages, first, tail] at run
          | some rest =>
              simp only [recoverStages, first, tail,
                Option.map_some, Option.some.injEq] at run
              have firstBit := scan_sound (target stage) (observe stage)
                (actual stage) (points stage)
                (valid stage) bit first
              have restBits := ih (stage + 1) rest tail
              rw [← run, firstBit, restBits]
              rfl

theorem recover_stages_complete {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (actual : Nat → Bool)
    (valid : ∀ stage point aimed,
      target stage point = some aimed → observe stage point = true →
        actual stage = !aimed)
    (witness : ∀ stage, ∃ point ∈ points stage, ∃ aimed,
      target stage point = some aimed ∧ observe stage point = true)
    (remaining stage : Nat) :
    recoverStages points target observe remaining stage =
      some (expectedBits actual remaining stage) := by
  induction remaining generalizing stage with
  | zero => simp [recoverStages, expectedBits]
  | succ previous ih =>
      have hasPoint := scan_complete (target stage) (observe stage)
        (points stage) (witness stage)
      obtain ⟨bit, hit⟩ := Option.isSome_iff_exists.mp hasPoint
      have correct := scan_sound (target stage) (observe stage)
        (actual stage) (points stage) (valid stage) bit hit
      simp [recoverStages, hit, correct, ih, expectedBits]

theorem missing_stage_if_run_missing {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (remaining stage : Nat)
    (missing : recoverStages points target observe remaining stage = none) :
    ∃ index, stage ≤ index ∧ index < stage + remaining ∧
      scan (target index) (observe index) (points index) = none := by
  induction remaining generalizing stage with
  | zero => simp [recoverStages] at missing
  | succ previous ih =>
      cases first : scan (target stage) (observe stage) (points stage) with
      | none => exact ⟨stage, by omega, by omega, first⟩
      | some bit =>
          have tail : recoverStages points target observe previous
              (stage + 1) = none := by
            cases result : recoverStages points target observe previous
                (stage + 1) with
            | none => rfl
            | some bits => simp [recoverStages, first, result] at missing
          obtain ⟨index, lower, upper, empty⟩ := ih (stage + 1) tail
          exact ⟨index, by omega, by omega, empty⟩

theorem empty_scan_forces_all_choices_continue
    {Choice G : Type}
    (choices : List Choice) (pointOf : Choice → G)
    (target : G → Option Bool) (observe : G → Bool)
    (continues : Choice → Bool)
    (goodAccepted : ∀ choice ∈ choices, continues choice = false →
      ∃ aimed, target (pointOf choice) = some aimed ∧
        observe (pointOf choice) = true)
    (empty : scan target observe (choices.map pointOf) = none) :
    ∀ choice ∈ choices, continues choice = true := by
  intro choice member
  by_cases ongoing : continues choice = true
  · exact ongoing
  · have good : continues choice = false := by
      cases value : continues choice <;> simp_all
    obtain ⟨aimed, classified, clear⟩ :=
      goodAccepted choice member good
    have present : pointOf choice ∈ choices.map pointOf :=
      List.mem_map.mpr ⟨choice, member, rfl⟩
    have found := scan_complete target observe (choices.map pointOf)
      ⟨pointOf choice, present, aimed, classified, clear⟩
    rw [empty] at found
    cases found

def recoverScalar {G : Type} [AddCommGroup G] [DecidableEq G]
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (base publicPoint : G) : Option Nat :=
  (recoverStages points target observe 123 0).bind fun bits =>
    (finalBitFromPublic base (coefficient 1 bits) publicPoint).map fun bit =>
      2 * coefficient 1 bits + if bit then 1 else 0

theorem full_123_stage_result {G : Type} [AddCommGroup G]
    [DecidableEq G]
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
    (bits : List Bool)
    (run : recoverStages points target observe 123 0 = some bits) :
    recoverScalar points target observe base publicPoint = some secret := by
  have bitsEq := recover_stages_sound points target observe actual valid
    123 0 bits run
  have final := finalBitFromPublic_correct base
    (coefficient 1 (expectedBits actual 123 0)) lastBit nonzero
  rw [← encoded, ← given] at final
  rw [bitsEq] at run
  simp [recoverScalar, run, final, encoded]

theorem wrong_or_missing_requires_empty_stage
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
      scan (target stage) (observe stage) (points stage) = none := by
  cases run : recoverStages points target observe 123 0 with
  | none =>
      obtain ⟨stage, _, upper, empty⟩ :=
        missing_stage_if_run_missing points target observe 123 0 run
      exact ⟨stage, by omega, empty⟩
  | some bits =>
      exact False.elim (bad (full_123_stage_result points target observe
        actual base publicPoint secret lastBit valid nonzero given encoded
        bits run))

end Cryptopals.Fault66BoundedStageControl
