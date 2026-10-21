import SEAElkiesTotalCallbacks
import SEAElkiesSourceRunVisits

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! A successful source scan reaches every kernel guard. Combined with
the literal homogenized quotient recurrence, the checked recursive
callbacks supply the kernel-zero half of the finite leaf transcript. -/
namespace Cryptopals.SEAElkiesCheckedKernelVisits

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesSourceControlFlow SEAElkiesHostRetryReturn
open SEAElkiesSourceComparisonVisits SEAElkiesPureGuards
open SEAElkiesTotalCallbacks SEAElkiesInstantiatedCallbacks
open SEAElkiesReachedTrajectory

theorem scan_success_kernel (d : Nat) {S : Type*}
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (remaining : List (Fin d)) (acc result : List Nat)
    (index : Fin d) (member : index ∈ remaining)
    (success : scan d kernel compare advance remaining acc =
      .ok (some result)) :
    kernel index = .ok true := by
  induction remaining generalizing acc result with
  | nil => simp at member
  | cons head rest ih =>
      rcases List.mem_cons.mp member with equal | tailMember
      · subst head
        exact (scan_success_head d kernel compare advance
          index rest acc result success).1
      · cases rest with
        | nil => simp at tailMember
        | cons next tail =>
            obtain ⟨nextAcc, tailSuccess⟩ :=
              scan_success_tail d kernel compare advance
                head next tail acc result success
            exact ih nextAcc result tailMember tailSuccess

theorem attempt_result_kernel {F : Type*} [Field F]
    (curve : Polynomial F) (d : Nat)
    (order : ∀ component : RuntimeComponent F,
      Except (RuntimeSplit curve component) Bool)
    (prepare : ∀ component : RuntimeComponent F,
      Except (RuntimeSplit curve component) Unit)
    (kernel : ∀ component : RuntimeComponent F,
      Fin d → Except (RuntimeSplit curve component) Bool)
    (compare : ∀ component : RuntimeComponent F,
      Fin d × Bool → Except (RuntimeSplit curve component) Bool)
    (advance : ∀ component : RuntimeComponent F,
      Fin d → Except (RuntimeSplit curve component) Unit)
    (component : RuntimeComponent F) (residue : Nat)
    (returned : attempt curve d order prepare kernel compare advance
      component = .result residue) (index : Fin d) :
    kernel component index = .ok true := by
  have successfulRun :=
    (attempt_result_iff curve d order prepare kernel compare advance
      component residue).mp returned
  obtain ⟨entries, scanned⟩ := run_success_scan d
    (order component) (prepare component) (kernel component)
    (compare component) (advance component) residue successfulRun
  exact scan_success_kernel d (kernel component) (compare component)
    (advance component) (List.finRange d) [] entries index
    (by simp) scanned

theorem accepted_leaf_kernel_zero (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K) (d : Nat)
    (kernelLow : List (ZMod p)) (nonempty : kernelLow ≠ [])
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component) (residue : Nat)
    (accepted : sourceRetryTrace ctx.curve
      (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun child index => kernelCall p ctx.curve child ctx.a
          kernelLow nonempty index.val)
        (fun child candidate => compare p ctx child candidate)
        (fun child index => advance p ctx child index.val))
      component = some residue) :
    ∃ leaf : RuntimeComponent (ZMod p),
      leaf.modulus ∣ component.modulus ∧
      Valid ctx.original ctx.curve leaf ∧ RootNormalized leaf ∧
      ∀ index : Fin d,
        (SEAElkiesQuotientKernelCheck.quotientKernelAt
          leaf.modulus ctx.curve
          (SEAElkiesIncrementalBaseChange.qincrement
            leaf.modulus ctx.curve ctx.a
            (SEAElkiesLeafTranscript.componentBase leaf) index.val).x
          (SEAElkiesIncrementalBaseChange.qincrement
            leaf.modulus ctx.curve ctx.a
            (SEAElkiesLeafTranscript.componentBase leaf) index.val).z
          (kernelLow.getLast nonempty) kernelLow.dropLast.reverse).2 =
          SchoofTorsionRing.zero := by
  obtain ⟨leaf, returned, divides, leafValid, leafNormalized⟩ :=
    accepted_with_all_checked_callbacks p ctx d kernelLow nonempty
      component valid normalized residue accepted
  refine ⟨leaf, divides, leafValid, leafNormalized, ?_⟩
  intro index
  have passed := attempt_result_kernel ctx.curve d
    (orderCall ctx.curve) (prepare ctx.curve)
    (fun child next => kernelCall p ctx.curve child ctx.a
      kernelLow nonempty next.val)
    (fun child candidate => compare p ctx child candidate)
    (fun child next => advance p ctx child next.val)
    leaf residue returned index
  have guarded : kernelGuard p ctx.curve leaf ctx.a kernelLow
      nonempty index.val = true := by
    exact Except.ok.inj (by simpa only [kernelCall] using passed)
  exact (kernelGuard_iff_zero p ctx.curve leaf ctx.a kernelLow
    nonempty index.val).mp guarded

/-- With the host's monic-kernel guard, the accepted leaf supplies exactly
the kernel-zero component expected by the finite source transcript. -/
theorem accepted_leaf_monic_kernel_zero (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K) (d : Nat)
    (kernelLow : List (ZMod p)) (nonempty : kernelLow ≠ [])
    (leadingOne : kernelLow.getLast nonempty = 1)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component) (residue : Nat)
    (accepted : sourceRetryTrace ctx.curve
      (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun child index => kernelCall p ctx.curve child ctx.a
          kernelLow nonempty index.val)
        (fun child candidate => compare p ctx child candidate)
        (fun child index => advance p ctx child index.val))
      component = some residue) :
    ∃ leaf : RuntimeComponent (ZMod p),
      leaf.modulus ∣ component.modulus ∧
      Valid ctx.original ctx.curve leaf ∧ RootNormalized leaf ∧
      ∀ index : Fin d,
        (SEAElkiesQuotientKernelCheck.quotientKernelAt
          leaf.modulus ctx.curve
          (SEAElkiesIncrementalBaseChange.qincrement
            leaf.modulus ctx.curve ctx.a
            (SEAElkiesLeafTranscript.componentBase leaf) index.val).x
          (SEAElkiesIncrementalBaseChange.qincrement
            leaf.modulus ctx.curve ctx.a
            (SEAElkiesLeafTranscript.componentBase leaf) index.val).z
          1 kernelLow.dropLast.reverse).2 = SchoofTorsionRing.zero := by
  obtain ⟨leaf, divides, leafValid, leafNormalized, guards⟩ :=
    accepted_leaf_kernel_zero p ctx d kernelLow nonempty
      component valid normalized residue accepted
  refine ⟨leaf, divides, leafValid, leafNormalized, ?_⟩
  intro index
  simpa only [leadingOne] using guards index

end Cryptopals.SEAElkiesCheckedKernelVisits
