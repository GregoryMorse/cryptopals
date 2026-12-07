import Fault66BoundedStageControl
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! The hosts generate scalar candidates on demand. The finite probability
model may instead expose a complete candidate tape. The scanner observes
only the prefix through its first success, so filling unread slots does not
change the result. Exhaustion consumes the whole bounded stage. -/
namespace Cryptopals.Fault66LazyCandidateScan

open Cryptopals.FaultOracle
open Cryptopals.Fault66BoundedStageControl

theorem scan_append {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (consumed unread : List G) :
    scan target observe (consumed ++ unread) =
      match scan target observe consumed with
      | some bit => some bit
      | none => scan target observe unread := by
  induction consumed with
  | nil => simp [scan]
  | cons point rest ih =>
      cases aimed : target point with
      | none => simpa [scan, aimed] using ih
      | some bit =>
          cases accepted : observe point with
          | false => simpa [scan, aimed, accepted] using ih
          | true => simp [scan, aimed, accepted]

theorem successful_scan_ignores_unread {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (consumed unread : List G) (bit : Bool)
    (success : scan target observe consumed = some bit) :
    scan target observe (consumed ++ unread) = some bit := by
  rw [scan_append, success]

theorem bounded_lazy_eager_scan_agree {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (consumed unread : List G) (budget : Nat)
    (fullLength : (consumed ++ unread).length = budget)
    (completed : (scan target observe consumed).isSome ∨
      consumed.length = budget) :
    scan target observe (consumed ++ unread) =
      scan target observe consumed := by
  rcases completed with hit | exhausted
  · obtain ⟨bit, result⟩ := Option.isSome_iff_exists.mp hit
    exact successful_scan_ignores_unread target observe
      consumed unread bit result |>.trans result.symm
  · have noUnread : unread = [] := by
      have size : (consumed ++ unread).length =
          consumed.length + unread.length := by simp
      rw [fullLength] at size
      have zero : unread.length = 0 := by omega
      exact List.length_eq_zero_iff.mp zero
    simp [noUnread]

theorem recover_stages_scan_ext {G : Type}
    (first second : Nat → List G)
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (same : ∀ stage,
      scan (target stage) (observe stage) (first stage) =
      scan (target stage) (observe stage) (second stage))
    (remaining stage : Nat) :
    recoverStages first target observe remaining stage =
      recoverStages second target observe remaining stage := by
  induction remaining generalizing stage with
  | zero => rfl
  | succ previous ih =>
      simp only [recoverStages, same stage]
      cases result : scan (target stage) (observe stage)
          (second stage) with
      | none => rfl
      | some bit =>
          rw [ih (stage + 1)]

theorem recover_scalar_lazy_eager_agree
    {G : Type} [AddCommGroup G] [DecidableEq G]
    (consumed unread : Nat → List G)
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (base publicPoint : G) (budget : Nat)
    (fullLength : ∀ stage,
      (consumed stage ++ unread stage).length = budget)
    (completed : ∀ stage,
      (scan (target stage) (observe stage)
        (consumed stage)).isSome ∨
      (consumed stage).length = budget) :
    recoverScalar consumed target observe base publicPoint =
      recoverScalar (fun stage => consumed stage ++ unread stage)
        target observe base publicPoint := by
  have same (stage : Nat) :
      scan (target stage) (observe stage) (consumed stage) =
        scan (target stage) (observe stage)
          (consumed stage ++ unread stage) :=
    (bounded_lazy_eager_scan_agree (target stage) (observe stage)
      (consumed stage) (unread stage) budget
      (fullLength stage) (completed stage)).symm
  unfold recoverScalar
  rw [recover_stages_scan_ext consumed
    (fun stage => consumed stage ++ unread stage)
    target observe same 123 0]

end Cryptopals.Fault66LazyCandidateScan
