import SEAElkiesScanProgram

set_option autoImplicit false

/-! Complete arithmetic, cache and state bounds for every half-scan
outcome. Neither successful comparisons nor successful additions are
premises of these bounds. The history envelope is derived by induction. -/
namespace Cryptopals.SEAElkiesScanWork

open SchoofPointRuntime SchoofReachedWork SchoofPointBranchRules SchoofPointScheduleBounds
open SEAElkiesScanControl SEAElkiesScanProgram

abbrev Point := SEAElkiesScanProgram.Point

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem checked (ctx : Context p height width) (ell bits counterBits : Nat)
    (ellBound : ell.size ≤ bits) (low : List Int) (leading : Int) (input : List Int)
    (inputBound : SchoofSignedProductWork.Bounded height width input) (frobenius seed : Point)
    (hf : GoodPoint p height width frobenius) (hs : GoodPoint p height width seed)
    (rows : List Nat) (legal : ∀ scalar ∈ rows, 0 < scalar ∧ 2*scalar < ell)
    (cursor count : Nat) (cursorBound : cursor.size ≤ bits)
    (counterBound : (count+2*rows.length+1).size ≤ counterBits)
    (current : Point) (hc : GoodPoint p height width current) (history : List Nat)
    (good : SEAElkiesSignedMatchesWork.Good bits count history) :
    Checked ctx (queries rows.length) (budget ctx low leading bits counterBits rows count)
      (execute ctx ell low leading input frobenius seed rows cursor current history)
      (reference ctx ell low leading input frobenius seed rows current history) (post bits count rows.length) := by
  induction rows generalizing cursor count current history with
  | nil =>
      have done := SchoofPointScalarWork.charge_checked ctx (guardFee ell cursor) 0 4
        (returnRun (some history) 4) (.ok (some history)) (post bits count 0)
        (return_checked ctx (some history) 4 (post bits count 0) (by simpa [post,SEAElkiesSignedRowWork.OptionGood] using good))
      have widened := checked_weaken ctx 0 (guardFee ell cursor+4+1) 0 (controlBudget bits+5)
        _ _ _ done le_rfl (by have := guard_fee_bound ell cursor bits ellBound cursorBound; omega)
      simpa only [execute,reference,budget,List.length_nil,queries_zero] using widened
  | cons scalar rest ih =>
      have domain := legal scalar List.mem_cons_self
      have scalarBound : scalar.size ≤ bits := (Nat.size_le_size (by omega)).trans ellBound
      have nextBound : (scalar+1).size ≤ bits := (next_counter_bound ell scalar domain.1 domain.2).trans ellBound
      have restLegal : ∀ entry ∈ rest, 0 < entry ∧ 2*entry < ell :=
        fun entry member => legal entry (List.mem_cons_of_mem scalar member)
      have nextCounter : (count+2+2*rest.length+1).size ≤ counterBits := by
        have same : count+2+2*rest.length+1=count+2*(scalar::rest).length+1 := by simp; omega
        rw [same]
        exact counterBound
      have rowCounter : (count+1).size ≤ counterBits :=
        (Nat.size_le_size (by omega)).trans counterBound
      let tailBudget := budget ctx low leading bits counterBits rest (count+2)
      let laterQueries := (if rest.isEmpty then 0 else 6)+queries rest.length
      let laterBudget := SchoofPointHostWork.addBudget ctx+tailBudget+2*controlBudget bits+3
      have after : ∀ answer, SEAElkiesSignedRowWork.OptionGood bits (count+2) answer →
          Checked ctx laterQueries laterBudget
            (match answer with
             | none => returnRun none 4
             | some saved => SchoofPointScalarWork.charge (advanceFee ell scalar)
                 (if rest.isEmpty then SchoofPointScalarWork.charge (incrementFee scalar)
                     (execute ctx ell low leading input frobenius seed rest (scalar+1) current saved)
                  else bind (SchoofPointHostWork.addHost ctx input current seed)
                    (fun next => SchoofPointScalarWork.charge (incrementFee scalar)
                      (execute ctx ell low leading input frobenius seed rest (scalar+1) next saved))))
            (match answer with
             | none => .ok none
             | some saved =>
                 if rest.isEmpty then reference ctx ell low leading input frobenius seed rest current saved
                 else (SchoofPointAdditionWork.addReference ctx input current seed).bind
                   (fun next => reference ctx ell low leading input frobenius seed rest next saved))
            (post bits count (scalar::rest).length) := by
        intro answer answerGood
        cases answer with
        | none =>
            exact checked_weaken ctx 0 4 laterQueries laterBudget _ _ _
              (return_checked ctx none 4 (post bits count (scalar::rest).length) trivial)
              (Nat.zero_le _) (by dsimp [laterBudget]; unfold controlBudget; omega)
        | some saved =>
            change SEAElkiesSignedMatchesWork.Good bits (count+2) saved at answerGood
            have recursive : ∀ next, GoodPoint p height width next →
                Checked ctx (queries rest.length) tailBudget
                  (execute ctx ell low leading input frobenius seed rest (scalar+1) next saved)
                  (reference ctx ell low leading input frobenius seed rest next saved)
                  (post bits count (scalar::rest).length) := by
              intro next nextGood
              have done := ih restLegal (scalar+1) (count+2) nextBound nextCounter next nextGood saved answerGood
              have same : count+2+2*rest.length=count+2*(scalar::rest).length := by simp; omega
              simpa only [post,same] using done
            have incremented : ∀ next, GoodPoint p height width next →
                Checked ctx (queries rest.length) (controlBudget bits+tailBudget+1)
                  (SchoofPointScalarWork.charge (incrementFee scalar)
                    (execute ctx ell low leading input frobenius seed rest (scalar+1) next saved))
                  (reference ctx ell low leading input frobenius seed rest next saved)
                  (post bits count (scalar::rest).length) := by
              intro next nextGood
              have done := SchoofPointScalarWork.charge_checked ctx (incrementFee scalar) _ _ _ _ _ (recursive next nextGood)
              exact checked_weaken ctx _ _ _ _ _ _ _ done le_rfl
                (by have := increment_fee_bound scalar bits scalarBound; omega)
            have advanced : Checked ctx laterQueries
                (SchoofPointHostWork.addBudget ctx+tailBudget+controlBudget bits+2)
                (if rest.isEmpty then SchoofPointScalarWork.charge (incrementFee scalar)
                    (execute ctx ell low leading input frobenius seed rest (scalar+1) current saved)
                 else bind (SchoofPointHostWork.addHost ctx input current seed)
                   (fun next => SchoofPointScalarWork.charge (incrementFee scalar)
                     (execute ctx ell low leading input frobenius seed rest (scalar+1) next saved)))
                (if rest.isEmpty then reference ctx ell low leading input frobenius seed rest current saved
                 else (SchoofPointAdditionWork.addReference ctx input current seed).bind
                   (fun next => reference ctx ell low leading input frobenius seed rest next saved))
                (post bits count (scalar::rest).length) := by
              by_cases empty : rest.isEmpty=true
              · simpa only [empty,ite_true,laterQueries,Nat.zero_add] using
                  checked_weaken ctx _ _ _ _ _ _ _ (incremented current hc) le_rfl (by omega)
              · have joined := checked_bind ctx 6 (SchoofPointHostWork.addBudget ctx)
                  (queries rest.length) (controlBudget bits+tailBudget+1)
                  (SchoofPointHostWork.addHost ctx input current seed)
                  (fun next => SchoofPointScalarWork.charge (incrementFee scalar)
                    (execute ctx ell low leading input frobenius seed rest (scalar+1) next saved))
                  (SchoofPointAdditionWork.addReference ctx input current seed)
                  (fun next => reference ctx ell low leading input frobenius seed rest next saved)
                  (GoodPoint p height width) (post bits count (scalar::rest).length)
                  (SchoofPointHostWork.add_checked ctx input inputBound current seed hc hs) incremented
                have arithmetic : SchoofPointHostWork.addBudget ctx+(controlBudget bits+tailBudget+1)+1=
                    SchoofPointHostWork.addBudget ctx+tailBudget+controlBudget bits+2 := by omega
                rw [arithmetic] at joined
                simpa only [empty,Bool.false_eq_true,ite_false,laterQueries] using joined
            have charged := SchoofPointScalarWork.charge_checked ctx (advanceFee ell scalar) _ _ _ _ _ advanced
            exact checked_weaken ctx _ _ _ _ _ _ _ charged le_rfl
              (by have := advance_fee_bound ell scalar bits ellBound scalarBound; dsimp [laterBudget]; omega)
      have row := SEAElkiesSignedRowWork.checked ctx bits count counterBits ell scalar ellBound scalarBound
        low leading frobenius current hf hc history good rowCounter
      have joined := checked_bind ctx 8 (SEAElkiesSignedRowWork.genericBudget ctx low leading bits count counterBits)
        laterQueries laterBudget _ _ _ _ (SEAElkiesSignedRowWork.OptionGood bits (count+2))
        (post bits count (scalar::rest).length) row after
      have charged := SchoofPointScalarWork.charge_checked ctx (guardFee ell scalar) _ _ _ _ _ joined
      have querySame : 8+laterQueries=queries (scalar::rest).length := by
        dsimp [laterQueries]
        rw [queries_step]
        cases rest with
        | nil => rfl
        | cons next tail => simp only [List.isEmpty_cons,List.length_cons,Bool.false_eq_true,ite_false,Nat.add_eq_zero_iff,one_ne_zero,and_false]; omega
      have widened := checked_weaken ctx _ _ (queries (scalar::rest).length)
        (budget ctx low leading bits counterBits (scalar::rest) count) _ _ _ charged
        (by omega) (by
          have := guard_fee_bound ell scalar bits ellBound scalarBound
          dsimp [budget,laterBudget,tailBudget]
          omega)
      rw [execute,reference]
      exact widened

end Cryptopals.SEAElkiesScanWork
