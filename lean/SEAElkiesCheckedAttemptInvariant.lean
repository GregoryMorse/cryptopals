import SEAElkiesSourceControlFlow
import SEAElkiesCheckedRetryInvariant

set_option autoImplicit false

/-! A source attempt's first split is returned by one of the operations
it actually visits. Thus preservation receipts for the order, preparation,
kernel, signed comparison, and point advance callbacks compose through
the complete ordered scan and recursive retry. -/
namespace Cryptopals.SEAElkiesCheckedAttemptInvariant

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesReachedTrajectory SEAElkiesSourceControlFlow
open SEAElkiesHostRetryReturn SEAElkiesCheckedRetryInvariant
open SEAElkiesSignedScan SEAElkiesSignedScanLoop SEAElkiesHostMatchLoop

private def Safe {S A : Type*} (P : S → Prop) (result : Except S A) : Prop :=
  ∀ failed, result = .error failed → P failed

private theorem safe_ok {S A : Type*} (P : S → Prop) (value : A) :
    Safe P (.ok value) := by
  intro failed returned
  cases returned

private theorem safe_bind {S A B : Type*} (P : S → Prop)
    (first : Except S A) (next : A → Except S B)
    (firstSafe : Safe P first) (nextSafe : ∀ value, Safe P (next value)) :
    Safe P (first.bind next) := by
  cases first with
  | error failed =>
      intro other returned
      have equal : failed = other := by
        simpa [Except.bind] using returned
      subst other
      exact firstSafe failed rfl
  | ok value =>
      exact nextSafe value

private theorem safe_scan (d : Nat) {S : Type*} (P : S → Prop)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (kernelSafe : ∀ index, Safe P (kernel index))
    (compareSafe : ∀ pair, Safe P (compare pair))
    (advanceSafe : ∀ index, Safe P (advance index))
    (remaining : List (Fin d)) (acc : List Nat) :
    Safe P (scan d kernel compare advance remaining acc) := by
  induction remaining generalizing acc with
  | nil =>
      exact safe_ok P (some acc)
  | cons index rest ih =>
      unfold scan
      apply safe_bind P (kernel index)
        (fun passed =>
          if !passed then .ok none else do
            let positive ← compare (index, true)
            let acc := appendHit acc positive (signedScalar d (index, true))
            let negative ← compare (index, false)
            let acc := appendHit acc negative (signedScalar d (index, false))
            let _ ← if rest.isEmpty then Except.ok () else advance index
            scan d kernel compare advance rest acc)
        (kernelSafe index)
      intro passed
      cases passed with
      | false => exact safe_ok P none
      | true =>
          apply safe_bind P (compare (index, true)) _
            (compareSafe (index, true))
          intro positive
          apply safe_bind P (compare (index, false)) _
            (compareSafe (index, false))
          intro negative
          let acc' := appendHit
            (appendHit acc positive (signedScalar d (index, true)))
            negative (signedScalar d (index, false))
          cases rest with
          | nil =>
              change Safe P ((Except.ok () : Except S Unit).bind
                (fun _ => scan d kernel compare advance [] acc'))
              exact safe_bind P (.ok ())
                (fun _ => scan d kernel compare advance [] acc')
                (safe_ok P ()) (fun _ => ih acc')
          | cons next tail =>
              change Safe P ((advance index).bind
                (fun _ => scan d kernel compare advance (next :: tail) acc'))
              exact safe_bind P (advance index)
                (fun _ => scan d kernel compare advance (next :: tail) acc')
                (advanceSafe index) (fun _ => ih acc')

private theorem safe_run (d : Nat) {S : Type*} (P : S → Prop)
    (order : Except S Bool) (prepare : Except S Unit)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (orderSafe : Safe P order)
    (prepareSafe : Safe P prepare)
    (kernelSafe : ∀ index, Safe P (kernel index))
    (compareSafe : ∀ pair, Safe P (compare pair))
    (advanceSafe : ∀ index, Safe P (advance index)) :
    Safe P (run d order prepare kernel compare advance) := by
  unfold run
  apply safe_bind P order _ orderSafe
  intro passed
  cases passed with
  | false => exact safe_ok P none
  | true =>
      apply safe_bind P prepare _ prepareSafe
      intro _
      apply safe_bind P
        (scan d kernel compare advance (List.finRange d) []) _
        (safe_scan d P kernel compare advance kernelSafe compareSafe
          advanceSafe (List.finRange d) [])
      intro entries
      cases entries with
      | none => exact safe_ok P none
      | some values =>
          by_cases singleton : values.length = 1
          · simp only [singleton, Safe]
            intro failed returned
            change (Except.ok values.head? : Except S (Option Nat)) =
              .error failed at returned
            cases returned
          · simp only [Safe]
            intro failed returned
            have notSingleton : (values.length == 1) = false := by
              simp [singleton]
            simp only [notSingleton] at returned
            change (Except.ok none : Except S (Option Nat)) =
              .error failed at returned
            cases returned

/-- The first split in the ordered attempt is one of the reached callback
splits. No later callback or comparison branch can replace that error. -/
theorem attempt_split_invariant {F : Type*} [Field F]
    (f : Polynomial F) (d : Nat)
    (order : ∀ component : RuntimeComponent F,
      Except (RuntimeSplit f component) Bool)
    (prepare : ∀ component : RuntimeComponent F,
      Except (RuntimeSplit f component) Unit)
    (kernel : ∀ component : RuntimeComponent F,
      Fin d → Except (RuntimeSplit f component) Bool)
    (compare : ∀ component : RuntimeComponent F,
      Fin d × Bool → Except (RuntimeSplit f component) Bool)
    (advance : ∀ component : RuntimeComponent F,
      Fin d → Except (RuntimeSplit f component) Unit)
    (component : RuntimeComponent F)
    (P : RuntimeSplit f component → Prop)
    (orderSafe : ∀ children, order component = .error children → P children)
    (prepareSafe : ∀ children, prepare component = .error children → P children)
    (kernelSafe : ∀ index children,
      kernel component index = .error children → P children)
    (compareSafe : ∀ pair children,
      compare component pair = .error children → P children)
    (advanceSafe : ∀ index children,
      advance component index = .error children → P children)
    (children : RuntimeSplit f component)
    (returned : attempt f d order prepare kernel compare advance
      component = .split children) : P children := by
  have source := (attempt_split_iff f d order prepare kernel compare
    advance component children).mp returned
  exact safe_run d P (order component) (prepare component)
    (kernel component) (compare component) (advance component)
    orderSafe prepareSafe kernelSafe compareSafe advanceSafe
    children source

/-- Once each of the five source callbacks supplies its checked split
receipt, the complete attempt and both recursive child restarts preserve
validity and normalized roots through the accepted leaf. -/
theorem accepted_leaf_valid_normalized {F : Type*} [Field F]
    (original f : Polynomial F) (d : Nat)
    (order : ∀ component : RuntimeComponent F,
      Except (RuntimeSplit f component) Bool)
    (prepare : ∀ component : RuntimeComponent F,
      Except (RuntimeSplit f component) Unit)
    (kernel : ∀ component : RuntimeComponent F,
      Fin d → Except (RuntimeSplit f component) Bool)
    (compare : ∀ component : RuntimeComponent F,
      Fin d × Bool → Except (RuntimeSplit f component) Bool)
    (advance : ∀ component : RuntimeComponent F,
      Fin d → Except (RuntimeSplit f component) Unit)
    (orderPreserved : ∀ component children,
      Valid original f component → RootNormalized component →
      order component = .error children →
      SchoofIntegerSplitInvariant.Preserved original f children ∧
      RootNormalized children.left ∧ RootNormalized children.right)
    (preparePreserved : ∀ component children,
      Valid original f component → RootNormalized component →
      prepare component = .error children →
      SchoofIntegerSplitInvariant.Preserved original f children ∧
      RootNormalized children.left ∧ RootNormalized children.right)
    (kernelPreserved : ∀ component index children,
      Valid original f component → RootNormalized component →
      kernel component index = .error children →
      SchoofIntegerSplitInvariant.Preserved original f children ∧
      RootNormalized children.left ∧ RootNormalized children.right)
    (comparePreserved : ∀ component pair children,
      Valid original f component → RootNormalized component →
      compare component pair = .error children →
      SchoofIntegerSplitInvariant.Preserved original f children ∧
      RootNormalized children.left ∧ RootNormalized children.right)
    (advancePreserved : ∀ component index children,
      Valid original f component → RootNormalized component →
      advance component index = .error children →
      SchoofIntegerSplitInvariant.Preserved original f children ∧
      RootNormalized children.left ∧ RootNormalized children.right)
    (component : RuntimeComponent F)
    (valid : Valid original f component)
    (normalized : RootNormalized component)
    (residue : Nat)
    (accepted : sourceRetryTrace f
      (attempt f d order prepare kernel compare advance) component =
        some residue) :
    ∃ leaf : RuntimeComponent F,
      attempt f d order prepare kernel compare advance leaf =
        .result residue ∧
      leaf.modulus ∣ component.modulus ∧
      Valid original f leaf ∧ RootNormalized leaf := by
  apply successful_leaf_valid_normalized original f
    (attempt f d order prepare kernel compare advance) ?_ component
    valid normalized residue accepted
  intro child children childValid childRoot split
  apply attempt_split_invariant f d order prepare kernel compare advance
    child (fun found =>
      SchoofIntegerSplitInvariant.Preserved original f found ∧
      RootNormalized found.left ∧ RootNormalized found.right)
    ?_ ?_ ?_ ?_ ?_ children split
  · intro found returned
    exact orderPreserved child found childValid childRoot returned
  · intro found returned
    exact preparePreserved child found childValid childRoot returned
  · intro index found returned
    exact kernelPreserved child index found childValid childRoot returned
  · intro pair found returned
    exact comparePreserved child pair found childValid childRoot returned
  · intro index found returned
    exact advancePreserved child index found childValid childRoot returned

end Cryptopals.SEAElkiesCheckedAttemptInvariant
