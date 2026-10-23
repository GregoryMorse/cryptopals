import SEAElkiesCheckedAdvanceVisits

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! Classify failure of the literal ordered scan without assuming it
completed. A kernel rejection carries every earlier successful advance
and both signed comparisons; the other failure is an actual completed
scan with a nonsingleton match list. This exposes the exact obligations
needed to prove completion from the reconstructed cyclic kernel. -/
namespace Cryptopals.SEAOrderedFailure59

open SEAElkiesSourceControlFlow SEAElkiesHostMatchLoop SEAElkiesSignedScan

theorem earlier_mem_rejected_prefix (d : ℕ) (before after : List (Fin d))
    (index previous : Fin d) (partition : List.finRange d = before ++ index :: after)
    (earlier : previous.val < index.val) : previous ∈ before := by
  have lengths := congrArg List.length partition
  simp only [List.length_finRange, List.length_append, List.length_cons] at lengths
  have bound : before.length < d := by omega
  have position : (List.finRange d)[before.length]? = some index := by
    rw [partition]
    simp
  rw [List.getElem?_eq_getElem (by simpa only [List.length_finRange] using bound)] at position
  have same : before.length = index.val := by
    have finSame : (⟨before.length, bound⟩ : Fin d) = index := by simpa using position
    exact congrArg Fin.val finSame
  have member : previous ∈ (List.finRange d).take before.length :=
    (List.mem_take_iff_idxOf_lt (by simp : previous ∈ List.finRange d)).mpr
      (by simpa only [List.idxOf_finRange, same] using earlier)
  simpa only [partition, List.take_left] using member

theorem scan_none_has_rejected_prefix (d : ℕ) {S : Type*}
    (kernel : Fin d → Except S Bool) (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit) (remaining : List (Fin d)) (acc : List ℕ)
    (returned : scan d kernel compare advance remaining acc=.ok none) :
    ∃ before : List (Fin d), ∃ index : Fin d, ∃ after : List (Fin d),
      remaining=before++index::after ∧ kernel index=.ok false ∧
      (∀ previous ∈ before, kernel previous=.ok true) ∧
      (∀ previous ∈ before, ∃ positive negative,
        compare (previous,true)=.ok positive ∧ compare (previous,false)=.ok negative) ∧
      (∀ previous ∈ before, advance previous=.ok ()) := by
  induction remaining generalizing acc with
  | nil => simp [scan] at returned
  | cons head rest ih =>
    cases checked : kernel head with
    | error split =>
      rw [scan,checked] at returned
      cases returned
    | ok passed =>
      cases passed with
      | false => exact ⟨[],head,rest,rfl,checked,by simp,by simp,by simp⟩
      | true =>
        cases positive : compare (head,true) with
        | error split =>
          rw [scan,checked,positive] at returned
          cases returned
        | ok pos =>
          cases negative : compare (head,false) with
          | error split =>
            rw [scan,checked,positive,negative] at returned
            cases returned
          | ok neg =>
            cases rest with
            | nil =>
              rw [scan,checked,positive,negative] at returned
              cases returned
            | cons next tail =>
              cases moved : advance head with
              | error split =>
                rw [scan,checked,positive,negative,moved] at returned
                cases returned
              | ok token =>
                cases token
                rw [scan,checked,positive,negative,moved] at returned
                change scan d kernel compare advance (next::tail)
                  (appendHit (appendHit acc pos (signedScalar d (head,true))) neg
                    (signedScalar d (head,false)))=.ok none at returned
                obtain ⟨before,index,after,partition,rejected,priorKernel,priorCompare,priorAdvance⟩ := ih _ returned
                refine ⟨head::before,index,after,?_,rejected,?_,?_,?_⟩
                · simp only [List.cons_append,← partition]
                · intro previous member
                  rcases List.mem_cons.mp member with same | beforeMember
                  · simpa only [same] using checked
                  · exact priorKernel previous beforeMember
                · intro previous member
                  rcases List.mem_cons.mp member with same | beforeMember
                  · subst previous
                    exact ⟨pos,neg,positive,negative⟩
                  · exact priorCompare previous beforeMember
                · intro previous member
                  rcases List.mem_cons.mp member with same | beforeMember
                  · simpa only [same] using moved
                  · exact priorAdvance previous beforeMember

theorem run_none_classification (d : ℕ) {S : Type*}
    (kernel : Fin d → Except S Bool) (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (returned : run d (.ok true) (.ok ()) kernel compare advance=.ok none) :
    (∃ before : List (Fin d), ∃ index : Fin d, ∃ after : List (Fin d),
      List.finRange d=before++index::after ∧ kernel index=.ok false ∧
      (∀ previous ∈ before, kernel previous=.ok true) ∧
      (∀ previous ∈ before, ∃ positive negative,
        compare (previous,true)=.ok positive ∧ compare (previous,false)=.ok negative) ∧
      (∀ previous ∈ before, advance previous=.ok ())) ∨
    (∃ entries : List ℕ, scan d kernel compare advance (List.finRange d) []=.ok (some entries) ∧
      entries.length≠1) := by
  cases scanned : scan d kernel compare advance (List.finRange d) [] with
  | error split =>
    rw [run,scanned] at returned
    cases returned
  | ok result =>
    cases result with
    | none => exact Or.inl (scan_none_has_rejected_prefix d kernel compare advance _ _ scanned)
    | some entries =>
      refine Or.inr ⟨entries,rfl,?_⟩
      intro singleton
      obtain ⟨entry,equal⟩ := List.length_eq_one_iff.mp singleton
      rw [run,scanned,equal] at returned
      cases returned

theorem run_ne_none_of_reached_guards (d : ℕ) {S : Type*}
    (kernel : Fin d → Except S Bool) (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (guard : ∀ index : Fin d,
      (∀ previous : Fin d, previous.val < index.val → advance previous = .ok ()) →
      kernel index = .ok true)
    (singleton : ∀ entries : List ℕ,
      scan d kernel compare advance (List.finRange d) [] = .ok (some entries) → entries.length = 1) :
    run d (.ok true) (.ok ()) kernel compare advance ≠ .ok none := by
  intro returned
  rcases run_none_classification d kernel compare advance returned with rejected | completed
  · obtain ⟨before,index,after,partition,failed,_,_,moved⟩ := rejected
    have passed := guard index (fun previous earlier =>
      moved previous (earlier_mem_rejected_prefix d before after index previous partition earlier))
    rw [failed] at passed
    cases passed
  · obtain ⟨entries,scanned,nonsingleton⟩ := completed
    exact nonsingleton (singleton entries scanned)

theorem completed_scan_singleton_of_result (d : ℕ) {S : Type*}
    (kernel : Fin d → Except S Bool) (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit) (entries : List ℕ)
    (scanned : scan d kernel compare advance (List.finRange d) [] = .ok (some entries))
    (scalar : ℕ)
    (selected : SEAElkiesSignedScanLoop.sourceResult d
      (fun pair => SEAElkiesSourceReturnReceipt.observedBool (compare pair)) = some scalar) :
    entries.length = 1 := by
  have hostMatches := SEAElkiesSourceReturnReceipt.scan_success_matches d kernel compare advance
    (List.finRange d) [] entries scanned
  have count : sourceCountResult d
      (fun pair => SEAElkiesSourceReturnReceipt.observedBool (compare pair)) = some scalar :=
    (source_count_result_eq d _).trans selected
  change (if (List.foldl (sourceStep d _) [] (List.finRange d)).length == 1
    then (List.foldl (sourceStep d _) [] (List.finRange d)).head? else none) = some scalar at count
  rw [← hostMatches] at count
  by_contra bad
  simp only [beq_iff_eq, bad, ↓reduceIte, reduceCtorEq] at count

end Cryptopals.SEAOrderedFailure59
