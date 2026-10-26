import SchoofMemoScheduleMeaning
import SchoofDivisionFree

set_option autoImplicit false

/-! The literal division-free memo route, including eager base entries,
repeated even reads, exact child order and one prepared fourth power. -/
namespace Cryptopals.SchoofDivisionFreeMemo

open SchoofTorsionRing SchoofIntBridge SchoofDivisionFree
open SchoofMemoizedRecurrence SchoofMemoScheduleWork

theorem fuel_stable (p : Nat) (a b : Int)
    (n left right : Nat) (enoughLeft : n < left) (enoughRight : n < right) :
    prePsiFuel p a b left n = prePsiFuel p a b right n := by
  induction n using Nat.strong_induction_on generalizing left right with
  | h n ih =>
      cases left with
      | zero => omega
      | succ left =>
        cases right with
        | zero => omega
        | succ right =>
          rw [prePsiFuel, prePsiFuel]
          by_cases small : n ≤ 4
          · simp only [ite_eq_left small]
          · simp only [ite_eq_right small]
            have childLaw : ∀ child ∈ SchoofDivisionMemo.dependencies n,
                prePsiFuel p a b left child = prePsiFuel p a b right child := by
              intro child member
              have smaller := SchoofDivisionMemo.dependencies_descend n child member
              exact ih child smaller left right (by omega) (by omega)
            by_cases odd : n % 2 = 1
            · simp only [ite_eq_left odd]
              rw [childLaw (n / 2 + 2) (by simp [SchoofDivisionMemo.dependencies, small, odd]),
                childLaw (n / 2) (by simp [SchoofDivisionMemo.dependencies, small, odd]),
                childLaw (n / 2 - 1) (by simp [SchoofDivisionMemo.dependencies, small, odd]),
                childLaw (n / 2 + 1) (by simp [SchoofDivisionMemo.dependencies, small, odd])]
            · simp only [ite_eq_right odd]
              rw [childLaw (n / 2 + 2) (by simp [SchoofDivisionMemo.dependencies, small, odd]),
                childLaw (n / 2) (by simp [SchoofDivisionMemo.dependencies, small, odd]),
                childLaw (n / 2 - 1) (by simp [SchoofDivisionMemo.dependencies, small, odd]),
                childLaw (n / 2 - 2) (by simp [SchoofDivisionMemo.dependencies, small, odd]),
                childLaw (n / 2 + 1) (by simp [SchoofDivisionMemo.dependencies, small, odd])]


theorem exists_value (p : Nat) (a b : Int) (n : Nat) :
    ∃ value, prePsiFuel p a b (n+1) n = some value := by
  by_cases zero : n=0
  · subst n
    exact ⟨[],rfl⟩
  · obtain ⟨value,returned,_⟩ := prePsiFuel_correct p a b n (n+1) (by omega) (by omega)
    exact ⟨value,returned⟩

noncomputable def spec (p : Nat) (a b : Int) (n : Nat) : List Int :=
  Classical.choose (exists_value p a b n)

theorem spec_returned (p : Nat) (a b : Int) (n fuel : Nat) (enough : n < fuel) :
    prePsiFuel p a b fuel n = some (spec p a b n) := by
  rw [fuel_stable p a b n fuel (n+1) enough (by omega)]
  exact Classical.choose_spec (exists_value p a b n)

theorem spec_base (p : Nat) (a b : Int) (n : Nat) (small : n ≤ 4) :
    spec p a b n = base p a b n := by
  have returned := spec_returned p a b n (n+2) (by omega)
  rw [prePsiFuel,ite_eq_left small] at returned
  exact (Option.some.inj returned).symm

def oddPrepared (p : Nat) (factor : List Int) (m : Nat)
    (upper middle lower high : List Int) : List Int :=
  let left := multiplyIntegerLoopsSkip p upper (cube p middle)
  let right := multiplyIntegerLoopsSkip p lower (cube p high)
  if m%2=0 then sourceIntegerDifference p (multiplyIntegerLoopsSkip p left factor) right
  else sourceIntegerDifference p left (multiplyIntegerLoopsSkip p right factor)

theorem odd_prepared_eq (p : Nat) (a b : Int) (m : Nat)
    (upper middle lower high : List Int) :
    oddPrepared p (psi2Fourth p a b) m upper middle lower high =
      oddStep p a b m upper middle lower high := by rfl

def assemble (p : Nat) (a b : Int) (factor : List Int)
    (n : Nat) (values : List (List Int)) : Option (List Int) :=
  if n ≤ 4 then some (base p a b n) else if n%2=1 then
    match values with
    | [upper,middle,lower,high] => some (oddPrepared p factor (n/2) upper middle lower high)
    | _ => none
  else
    match values with
    | [left,_,upper,lower,right,_,middle] => some (evenStep p middle upper left lower right)
    | _ => none

theorem assemble_spec (p : Nat) (a b : Int) (n : Nat) :
    assemble p a b (psi2Fourth p a b) n
      ((SchoofRecurrenceSchedule.children .divisionFree n).map (spec p a b)) =
        some (spec p a b n) := by
  have returned := spec_returned p a b n (n+2) (by omega)
  rw [prePsiFuel] at returned
  by_cases small : n ≤ 4
  · simpa only [assemble,ite_eq_left small] using returned
  · have childLaw : ∀ child ∈ SchoofDivisionMemo.dependencies n,
        prePsiFuel p a b (n+1) child = some (spec p a b child) := by
      intro child member
      exact spec_returned p a b child (n+1)
        (by have := SchoofDivisionMemo.dependencies_descend n child member; omega)
    by_cases odd : n%2=1
    · simp only [ite_eq_right small,ite_eq_left odd] at returned
      rw [childLaw (n/2+2) (by simp [SchoofDivisionMemo.dependencies,small,odd]),
        childLaw (n/2) (by simp [SchoofDivisionMemo.dependencies,small,odd]),
        childLaw (n/2-1) (by simp [SchoofDivisionMemo.dependencies,small,odd]),
        childLaw (n/2+1) (by simp [SchoofDivisionMemo.dependencies,small,odd])] at returned
      simpa [assemble,SchoofRecurrenceSchedule.children,small,odd,odd_prepared_eq] using returned
    · simp only [ite_eq_right small,ite_eq_right odd] at returned
      rw [childLaw (n/2+2) (by simp [SchoofDivisionMemo.dependencies,small,odd]),
        childLaw (n/2) (by simp [SchoofDivisionMemo.dependencies,small,odd]),
        childLaw (n/2-1) (by simp [SchoofDivisionMemo.dependencies,small,odd]),
        childLaw (n/2-2) (by simp [SchoofDivisionMemo.dependencies,small,odd]),
        childLaw (n/2+1) (by simp [SchoofDivisionMemo.dependencies,small,odd])] at returned
      simpa [assemble,SchoofRecurrenceSchedule.children,small,odd] using returned

def seeds (p : Nat) (a b : Int) : Cache (List Int) :=
  [(0,base p a b 0),(1,base p a b 1),(2,base p a b 2),
    (3,base p a b 3),(4,base p a b 4)]

theorem seeds_valid (p : Nat) (a b : Int) : Valid (spec p a b) (seeds p a b) := by
  have step4 := insert_valid (spec p a b) [] (empty_valid _) 4
  have step3 := insert_valid (spec p a b) _ step4 3
  have step2 := insert_valid (spec p a b) _ step3 2
  have step1 := insert_valid (spec p a b) _ step2 1
  have step0 := insert_valid (spec p a b) _ step1 0
  simpa only [seeds,spec_base p a b 0 (by decide),spec_base p a b 1 (by decide),
    spec_base p a b 2 (by decide),spec_base p a b 3 (by decide),
    spec_base p a b 4 (by decide)] using step0

theorem seeds_keys (p : Nat) (a b : Int) :
    SchoofMemoScheduleMeaning.keys (seeds p a b) = Finset.range 5 := by
  ext index
  simp only [SchoofMemoScheduleMeaning.keys,seeds,List.map_cons,List.map_nil,
    List.mem_toFinset,List.mem_cons,List.not_mem_nil,or_false,Finset.mem_range]
  omega

noncomputable def memoPrePsi (p : Nat) (a b : Int) (fuel n : Nat)
    (cache : Cache (List Int)) : Option (List Int × Cache (List Int)) :=
  evaluate (SchoofRecurrenceSchedule.children .divisionFree)
    (assemble p a b (psi2Fourth p a b)) fuel n cache

theorem memo_projection (p : Nat) (a b : Int) (fuel n : Nat) (enough : n < fuel)
    (cache : Cache (List Int)) (valid : Valid (spec p a b) cache) :
    ∃ final, memoPrePsi p a b fuel n cache = some (spec p a b n,final) ∧
      SchoofMemoScheduleMeaning.keys final =
        (run .divisionFree fuel n (SchoofMemoScheduleMeaning.keys cache)).cache ∧
      Valid (spec p a b) final :=
  SchoofMemoScheduleMeaning.evaluator_projection .divisionFree
    (assemble p a b (psi2Fourth p a b)) (spec p a b)
    (assemble_spec p a b) fuel n enough cache valid

theorem literal_seeded_entry (p : Nat) (a b : Int) (n : Nat) :
    ∃ final, memoPrePsi p a b (n+1) n (seeds p a b) = some (spec p a b n,final) ∧
      (SchoofMemoScheduleMeaning.keys final).card ≤ 5+9*(n.size+1) ∧
      (run .divisionFree (n+1) n (Finset.range 5)).misses ≤ 9*(n.size+1) ∧
      (run .divisionFree (n+1) n (Finset.range 5)).reads ≤ 63*(n.size+1)+1 := by
  obtain ⟨final,returned,projected,_⟩ := memo_projection p a b (n+1) n (by omega)
    (seeds p a b) (seeds_valid p a b)
  rw [seeds_keys] at projected
  refine ⟨final,returned,?_,misses_bound .divisionFree (n+1) n (Finset.range 5),
    reads_bound .divisionFree (n+1) n (Finset.range 5)⟩
  rw [projected]
  simpa only [Finset.card_range] using final_cache_bound .divisionFree (n+1) n (Finset.range 5)

theorem spec_meaning (p : Nat) (a b : Int) (n : Nat) (positive : 0 < n) :
    fromCoefficients (castCoefficients p (spec p a b n)) =
      (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int) := by
  obtain ⟨answer,returned,meaning⟩ := prePsiFuel_correct p a b n (n+1) positive (by omega)
  rw [spec_returned p a b n (n+1) (by omega)] at returned
  cases Option.some.inj returned
  exact meaning

end Cryptopals.SchoofDivisionFreeMemo
