import SEAElkiesCheckedKernelVisits

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! A successful signed scan executes point advance at each nonfinal
index. This exposes exactly the successful checked adder calls that must
be converted into visited addition branches for the leaf transcript. -/
namespace Cryptopals.SEAElkiesCheckedAdvanceVisits

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesSourceControlFlow SEAElkiesHostRetryReturn
open SEAElkiesSourceComparisonVisits SEAElkiesPureGuards
open SEAElkiesTotalCallbacks SEAElkiesInstantiatedCallbacks
open SEAElkiesReachedTrajectory

theorem scan_success_advance (d : Nat) {S : Type*}
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (remaining : List (Fin d)) (acc result : List Nat)
    (index : Fin d) (member : index ∈ remaining.dropLast)
    (success : scan d kernel compare advance remaining acc =
      .ok (some result)) :
    advance index = .ok () := by
  induction remaining generalizing acc result with
  | nil => simp at member
  | cons head rest ih =>
      cases rest with
      | nil => simp at member
      | cons next tail =>
          have membership : index = head ∨
              index ∈ (next :: tail).dropLast := by
            simpa only [List.dropLast_cons_cons, List.mem_cons] using member
          rcases membership with equal | tailMember
          · subst head
            obtain ⟨checked, _, _, positive, negative⟩ :=
              scan_success_head d kernel compare advance index
                (next :: tail) acc result success
            cases moved : advance index with
            | error split =>
                rw [scan, checked, positive, negative, moved] at success
                cases success
            | ok token =>
                cases token
                rfl
          · obtain ⟨nextAcc, tailSuccess⟩ :=
              scan_success_tail d kernel compare advance
                head next tail acc result success
            exact ih nextAcc result tailMember tailSuccess

theorem nonfinal_mem_finRange_dropLast (d steps : Nat)
    (bound : steps + 1 < d) :
    (⟨steps, by omega⟩ : Fin d) ∈ (List.finRange d).dropLast := by
  have member : (⟨steps, by omega⟩ : Fin d) ∈ List.finRange d := by
    simp
  rw [List.mem_dropLast_iff_idxOf_lt member]
  simpa using (show steps < d - 1 by omega)

theorem attempt_result_advance {F : Type*} [Field F]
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
      component = .result residue) (index : Fin d)
    (member : index ∈ (List.finRange d).dropLast) :
    advance component index = .ok () := by
  have successfulRun :=
    (attempt_result_iff curve d order prepare kernel compare advance
      component residue).mp returned
  obtain ⟨entries, scanned⟩ := run_success_scan d
    (order component) (prepare component) (kernel component)
    (compare component) (advance component) residue successfulRun
  exact scan_success_advance d (kernel component) (compare component)
    (advance component) (List.finRange d) [] entries index member scanned

theorem accepted_leaf_advance_calls (p : Nat) [Fact (Nat.Prime p)]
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
      ∀ index : Fin d, index ∈ (List.finRange d).dropLast →
        advance p ctx leaf index.val = .ok () := by
  obtain ⟨leaf, returned, divides, leafValid, leafNormalized⟩ :=
    accepted_with_all_checked_callbacks p ctx d kernelLow nonempty
      component valid normalized residue accepted
  refine ⟨leaf, divides, leafValid, leafNormalized, ?_⟩
  intro index member
  exact attempt_result_advance ctx.curve d
    (orderCall ctx.curve) (prepare ctx.curve)
    (fun child next => kernelCall p ctx.curve child ctx.a
      kernelLow nonempty next.val)
    (fun child candidate => compare p ctx child candidate)
    (fun child next => advance p ctx child next.val)
    leaf residue returned index member

/-- One accepted leaf simultaneously carries all monic-kernel zero
equations and all successful nonfinal point-advance calls. -/
theorem accepted_leaf_kernel_and_advance (p : Nat) [Fact (Nat.Prime p)]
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
      (∀ index : Fin d,
        (SEAElkiesQuotientKernelCheck.quotientKernelAt
          leaf.modulus ctx.curve
          (SEAElkiesIncrementalBaseChange.qincrement
            leaf.modulus ctx.curve ctx.a
            (SEAElkiesLeafTranscript.componentBase leaf) index.val).x
          (SEAElkiesIncrementalBaseChange.qincrement
            leaf.modulus ctx.curve ctx.a
            (SEAElkiesLeafTranscript.componentBase leaf) index.val).z
          1 kernelLow.dropLast.reverse).2 = SchoofTorsionRing.zero) ∧
      (∀ index : Fin d, index ∈ (List.finRange d).dropLast →
        advance p ctx leaf index.val = .ok ()) := by
  obtain ⟨leaf, returned, divides, leafValid, leafNormalized⟩ :=
    accepted_with_all_checked_callbacks p ctx d kernelLow nonempty
      component valid normalized residue accepted
  refine ⟨leaf, divides, leafValid, leafNormalized, ?_, ?_⟩
  · intro index
    have passed := SEAElkiesCheckedKernelVisits.attempt_result_kernel
      ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
      (fun child next => kernelCall p ctx.curve child ctx.a
        kernelLow nonempty next.val)
      (fun child candidate => compare p ctx child candidate)
      (fun child next => advance p ctx child next.val)
      leaf residue returned index
    have guarded : kernelGuard p ctx.curve leaf ctx.a kernelLow
        nonempty index.val = true :=
      Except.ok.inj (by simpa only [kernelCall] using passed)
    simpa only [leadingOne] using
      (kernelGuard_iff_zero p ctx.curve leaf ctx.a kernelLow
        nonempty index.val).mp guarded
  · intro index member
    exact attempt_result_advance ctx.curve d
      (orderCall ctx.curve) (prepare ctx.curve)
      (fun child next => kernelCall p ctx.curve child ctx.a
        kernelLow nonempty next.val)
      (fun child candidate => compare p ctx child candidate)
      (fun child next => advance p ctx child next.val)
      leaf residue returned index member

end Cryptopals.SEAElkiesCheckedAdvanceVisits
