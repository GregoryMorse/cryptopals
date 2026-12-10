import Fault66LazyCandidateScan

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Split a complete candidate tape just after the first successful
observation, or consume the entire tape if no observation succeeds. -/
namespace Cryptopals.Fault66FirstSuccessSplit

open Cryptopals.FaultOracle
open Cryptopals.Fault66BoundedStageControl
open Cryptopals.Fault66LazyCandidateScan

def firstSuccessSplit {G : Type}
    (target : G → Option Bool) (observe : G → Bool) :
    List G → List G × List G
  | [] => ([], [])
  | point :: rest =>
      match scan target observe [point] with
      | some _ => ([point], rest)
      | none =>
          let tail := firstSuccessSplit target observe rest
          (point :: tail.1, tail.2)

theorem split_reconstructs {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (tape : List G) :
    (firstSuccessSplit target observe tape).1 ++
      (firstSuccessSplit target observe tape).2 = tape := by
  induction tape with
  | nil => rfl
  | cons point rest ih =>
      cases hit : scan target observe [point] with
      | some bit => simp [firstSuccessSplit, hit]
      | none =>
          cases tail : firstSuccessSplit target observe rest with
          | mk used unread =>
              have restEq : used ++ unread = rest := by
                simpa only [tail] using ih
              simp only [firstSuccessSplit, hit, tail,
                List.cons_append, restEq]

theorem scan_cons_of_single_none {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (point : G) (rest : List G)
    (miss : scan target observe [point] = none) :
    scan target observe (point :: rest) =
      scan target observe rest := by
  have append := scan_append target observe [point] rest
  simpa only [List.singleton_append, miss] using append

theorem split_completed {G : Type}
    (target : G → Option Bool) (observe : G → Bool)
    (tape : List G) :
    (scan target observe
      (firstSuccessSplit target observe tape).1).isSome ∨
      (firstSuccessSplit target observe tape).1.length = tape.length := by
  induction tape with
  | nil => exact Or.inr rfl
  | cons point rest ih =>
      cases hit : scan target observe [point] with
      | some bit =>
          left
          simp only [firstSuccessSplit, hit]
          exact Option.isSome_some
      | none =>
          cases tail : firstSuccessSplit target observe rest with
          | mk used unread =>
              have tailCompleted :
                  (scan target observe used).isSome ∨
                    used.length = rest.length := by
                simpa only [tail] using ih
              rcases tailCompleted with success | exhausted
              · left
                simp only [firstSuccessSplit, hit, tail]
                rw [scan_cons_of_single_none target observe point used hit]
                exact success
              · right
                simp only [firstSuccessSplit, hit, tail,
                  List.length_cons]
                omega

/-- The first-success, on-demand scan and the complete candidate tape
produce the same recovered scalar or the same failure. -/
theorem recover_scalar_first_success_agree
    {G : Type} [AddCommGroup G] [DecidableEq G]
    (tape : Nat → List G)
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (base publicPoint : G) :
    recoverScalar
      (fun stage =>
        (firstSuccessSplit (target stage) (observe stage)
          (tape stage)).1)
      target observe base publicPoint =
    recoverScalar tape target observe base publicPoint := by
  let used : Nat → List G := fun stage =>
    (firstSuccessSplit (target stage) (observe stage)
      (tape stage)).1
  let unread : Nat → List G := fun stage =>
    (firstSuccessSplit (target stage) (observe stage)
      (tape stage)).2
  have same (stage : Nat) :
      scan (target stage) (observe stage) (used stage) =
        scan (target stage) (observe stage) (tape stage) := by
    have total : used stage ++ unread stage = tape stage :=
      split_reconstructs (target stage) (observe stage) (tape stage)
    have completed :
        (scan (target stage) (observe stage) (used stage)).isSome ∨
          (used stage).length = (tape stage).length :=
      split_completed (target stage) (observe stage) (tape stage)
    have equalScan := bounded_lazy_eager_scan_agree
      (target stage) (observe stage) (used stage) (unread stage)
      (tape stage).length (congrArg List.length total) completed
    exact equalScan.symm.trans
      (congrArg (scan (target stage) (observe stage)) total)
  unfold recoverScalar
  exact congrArg
    (fun bits : Option (List Bool) =>
      bits.bind fun recovered =>
        (finalBitFromPublic base (coefficient 1 recovered) publicPoint).map
          fun bit => 2 * coefficient 1 recovered + if bit then 1 else 0)
    (recover_stages_scan_ext used tape target observe same 123 0)

end Cryptopals.Fault66FirstSuccessSplit
