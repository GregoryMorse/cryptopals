import SEAElkiesScanWork

set_option autoImplicit false

/-! Original-input half-scan bounds. The match envelope is at most two
labels per original row. A successful comparison transcript and a
favorable unit cache are not inputs to the complete cost theorem. -/
namespace Cryptopals.SEAElkiesScanBudget

open SchoofPointRuntime SchoofReachedWork SchoofPointScheduleBounds
open SEAElkiesScanControl SEAElkiesScanProgram

abbrev Point := SEAElkiesScanProgram.Point
abbrev Value := SEAElkiesScanProgram.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

omit [Fact (Nat.Prime p)] in
theorem row_budget_mono (ctx : Context p height width) (low : List Int) (leading : Int)
    (bits counterBits small large : Nat) (order : small ≤ large) :
    SEAElkiesSignedRowWork.genericBudget ctx low leading bits small counterBits ≤
      SEAElkiesSignedRowWork.genericBudget ctx low leading bits large counterBits := by
  unfold SEAElkiesSignedRowWork.genericBudget SEAElkiesSignedRowWork.continuedBudget
    SEAElkiesSignedComparisonsWork.budget SEAElkiesSignedNegativeWork.budget
    SEAElkiesSignedNegativeWork.compareBudget SEAElkiesSignedMatchesWork.appendBudget
  gcongr

def uniformBudget (ctx : Context p height width) (low : List Int) (leading : Int)
    (bits counterBits count rows : Nat) : Nat :=
  controlBudget bits+5+rows*(SEAElkiesSignedRowWork.genericBudget ctx low leading bits count counterBits+
    SchoofPointHostWork.addBudget ctx+3*controlBudget bits+20)

omit [Fact (Nat.Prime p)] in
theorem budget_uniform (ctx : Context p height width) (low : List Int) (leading : Int)
    (bits counterBits count limit : Nat) (rows : List Nat) (envelope : count+2*rows.length ≤ limit) :
    budget ctx low leading bits counterBits rows count ≤
      uniformBudget ctx low leading bits counterBits limit rows.length := by
  induction rows generalizing count with
  | nil => simp [budget,uniformBudget]
  | cons scalar rest ih =>
      have next : count+2+2*rest.length ≤ limit := by simp only [List.length_cons] at envelope; omega
      have tail := ih (count+2) next
      have row := row_budget_mono ctx low leading bits counterBits count limit (by omega)
      simp only [budget,uniformBudget,List.length_cons,Nat.add_mul,Nat.one_mul] at *
      omega

def completeBudget (ctx : Context p height width) (ell : Nat) (low : List Int) (leading : Int) : Nat :=
  uniformBudget ctx low leading ell.size ell.size ell ((ell-1)/2)

noncomputable def execute (ctx : Context p height width) (ell : Nat) (low : List Int)
    (leading : Int) (input : List Int) (frobenius seed : Point) :
    Run Runtime Value (Option (List Nat)) :=
  SEAElkiesScanProgram.execute ctx ell low leading input frobenius seed (indices ell) 1 seed []

noncomputable def reference (ctx : Context p height width) (ell : Nat) (low : List Int)
    (leading : Int) (input : List Int) (frobenius seed : Point) : Except Value (Option (List Nat)) :=
  SEAElkiesScanProgram.reference ctx ell low leading input frobenius seed (indices ell) seed []

theorem complete_checked (ctx : Context p height width) (ell : Nat) (positive : 3 ≤ ell)
    (low : List Int) (leading : Int) (input : List Int)
    (inputBound : SchoofSignedProductWork.Bounded height width input) (frobenius seed : Point)
    (hf : GoodPoint p height width frobenius) (hs : GoodPoint p height width seed) :
    Checked ctx (queries ((ell-1)/2)) (completeBudget ctx ell low leading)
      (execute ctx ell low leading input frobenius seed)
      (reference ctx ell low leading input frobenius seed)
      (SEAElkiesSignedRowWork.OptionGood ell.size (2*((ell-1)/2))) := by
  have initial := SEAElkiesScanWork.checked ctx ell ell.size ell.size (Nat.le_refl _) low leading input inputBound
    frobenius seed hf hs (indices ell) (fun scalar member => indices_legal ell scalar member)
    1 0 (Nat.size_le_size (by omega))
    (Nat.size_le_size (by rw [indices_length]; omega)) seed hs [] ⟨by simp,by simp⟩
  have work := budget_uniform ctx low leading ell.size ell.size 0 ell (indices ell)
    (by rw [indices_length]; omega)
  have widened := checked_weaken ctx _ _ _ (completeBudget ctx ell low leading) _ _ _ initial le_rfl
    (by simpa only [completeBudget,indices_length] using work)
  simpa only [execute,reference,indices_length,post,Nat.zero_add] using widened

theorem complete_cache_growth (ctx : Context p height width) (ell : Nat) (positive : 3 ≤ ell)
    (low : List Int) (leading : Int) (input : List Int)
    (inputBound : SchoofSignedProductWork.Bounded height width input) (frobenius seed : Point)
    (hf : GoodPoint p height width frobenius) (hs : GoodPoint p height width seed)
    (state : Runtime) (valid : Valid ctx state) :
    (execute ctx ell low leading input frobenius seed state).state.units.length ≤
      state.units.length+8*((ell-1)/2)+6*((ell-1)/2-1) := by
  have growth := (complete_checked ctx ell positive low leading input inputBound frobenius seed hf hs state valid).2.2.1
  simpa only [entries,queries,Nat.add_assoc] using growth

theorem complete_work (ctx : Context p height width) (ell : Nat) (positive : 3 ≤ ell)
    (low : List Int) (leading : Int) (input : List Int)
    (inputBound : SchoofSignedProductWork.Bounded height width input) (frobenius seed : Point)
    (hf : GoodPoint p height width frobenius) (hs : GoodPoint p height width seed)
    (state : Runtime) (valid : Valid ctx state) :
    (execute ctx ell low leading input frobenius seed state).cost+
      statePotential ctx (execute ctx ell low leading input frobenius seed state).state ≤
      completeBudget ctx ell low leading+queries ((ell-1)/2)*
        queryBudget ctx (state.units.length+queries ((ell-1)/2))+statePotential ctx state :=
  (complete_checked ctx ell positive low leading input inputBound frobenius seed hf hs state valid).2.2.2.2

end Cryptopals.SEAElkiesScanBudget
