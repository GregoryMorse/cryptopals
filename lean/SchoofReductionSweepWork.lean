import SchoofSubtractionRowWork
import SchoofTrimWork

set_option autoImplicit false

/-! The descending schoolbook reduction loop. A visit is one actual
outer-loop iteration, including a skipped zero row. Lower indices are
not visited. Rows retain their high cells, exactly as both hosts do. -/
namespace Cryptopals.SchoofReductionSweepWork

open SchoofIntBridge SchoofCanonicalCoefficients

structure Report where
  values : List Int
  visits : Nat
  active : Nat
  updates : Nat
  cost : Nat

def run (p : Nat) (low : List Int) (degree : Nat) :
    (count : Nat) → (values : List Int) →
    (available : count ≤ values.length) → (lowLength : low.length = degree) → Report
  | 0, values, _, _ => ⟨values,0,0,0,1⟩
  | index+1, values, available, lowLength =>
      if step : degree ≤ index then
        let within : index < values.length := by omega
        let lead := values.get ⟨index,within⟩
        if lead = 0 then
          let later := run p low degree index values (by omega) lowLength
          ⟨later.values,later.visits+1,later.active,later.updates,later.cost+3⟩
        else
          let fits : index-degree+low.length ≤ values.length := by rw [lowLength]; omega
          let updated := subtractIntegerRow p values low (index-degree) lead fits
          let later := run p low degree index updated
            (by rw [subtractIntegerRow_length]; omega) lowLength
          ⟨later.values,later.visits+1,later.active+1,later.updates+degree,
            later.cost+SchoofSubtractionRowWork.rowCost p values low (index-degree) lead fits+3⟩
      else ⟨values,0,0,0,1⟩

theorem old_below (p : Nat) (low : List Int) (degree count : Nat) (values : List Int)
    (available : count ≤ values.length) (lowLength : low.length = degree) (below : count ≤ degree) :
    integerArraySweepSkip p low degree count values available lowLength = values := by
  induction count generalizing values with
  | zero => rfl
  | succ index ih =>
      have noStep : ¬ degree ≤ index := by omega
      simpa only [integerArraySweepSkip,noStep,↓reduceDIte] using ih values (by omega) (by omega)

theorem result_exact (p : Nat) (low : List Int) (degree count : Nat) (values : List Int)
    (available : count ≤ values.length) (lowLength : low.length = degree) :
    (run p low degree count values available lowLength).values =
      integerArraySweepSkip p low degree count values available lowLength := by
  induction count generalizing values with
  | zero => rfl
  | succ index ih =>
      by_cases step : degree ≤ index
      · simp only [run,integerArraySweepSkip,step,↓reduceDIte]
        split <;> exact ih _ _
      · simp only [run,integerArraySweepSkip,step,↓reduceDIte]
        exact (old_below p low degree index values (by omega) lowLength (by omega)).symm

theorem visits_exact (p : Nat) (low : List Int) (degree count : Nat) (values : List Int)
    (available : count ≤ values.length) (lowLength : low.length = degree) :
    (run p low degree count values available lowLength).visits = count-degree := by
  induction count generalizing values with
  | zero => simp only [run,Nat.zero_sub]
  | succ index ih =>
      by_cases step : degree ≤ index
      · simp only [run,step,↓reduceDIte]
        split <;> dsimp only <;> rw [ih] <;> omega
      · simp only [run,step,↓reduceDIte]; omega

theorem active_bound (p : Nat) (low : List Int) (degree count : Nat) (values : List Int)
    (available : count ≤ values.length) (lowLength : low.length = degree) :
    (run p low degree count values available lowLength).active ≤
      (run p low degree count values available lowLength).visits := by
  induction count generalizing values with
  | zero => simp only [run,le_refl]
  | succ index ih =>
      by_cases step : degree ≤ index
      · simp only [run,step,↓reduceDIte]
        split <;> dsimp only
        · exact (ih _ _).trans (Nat.le_succ _)
        · exact Nat.add_le_add_right (ih _ _) 1
      · simp only [run,step,↓reduceDIte,le_refl]

theorem updates_exact (p : Nat) (low : List Int) (degree count : Nat) (values : List Int)
    (available : count ≤ values.length) (lowLength : low.length = degree) :
    (run p low degree count values available lowLength).updates =
      (run p low degree count values available lowLength).active*degree := by
  induction count generalizing values with
  | zero => simp only [run,Nat.zero_mul]
  | succ index ih =>
      by_cases step : degree ≤ index
      · simp only [run,step,↓reduceDIte]
        split <;> dsimp only
        · exact ih _ _
        · rw [ih,Nat.add_mul,Nat.one_mul]
      · simp only [run,step,↓reduceDIte,Nat.zero_mul]

theorem result_length (p : Nat) (low : List Int) (degree count : Nat) (values : List Int)
    (available : count ≤ values.length) (lowLength : low.length = degree) :
    (run p low degree count values available lowLength).values.length = values.length := by
  induction count generalizing values with
  | zero => rfl
  | succ index ih =>
      by_cases step : degree ≤ index
      · simp only [run,step,↓reduceDIte]
        split <;> dsimp only <;> rw [ih]
        exact subtractIntegerRow_length _ _ _ _ _ _
      · simp only [run,step,↓reduceDIte]

theorem result_canonical (p : Nat) (positive : 0<p) (low : List Int) (degree count : Nat)
    (values : List Int) (available : count ≤ values.length) (lowLength : low.length = degree)
    (valid : Canonical p values) :
    Canonical p (run p low degree count values available lowLength).values := by
  rw [result_exact,canonical_iff_reduced p positive]
  exact integerArraySweepSkip_preserves_reduced p low degree count values available lowLength
    ((canonical_iff_reduced p positive values).mp valid)

theorem cost_bound (p bits : Nat) (positive : 0<p) (within : p<2^bits)
    (low : List Int) (degree count : Nat) (values : List Int)
    (available : count ≤ values.length) (lowLength : low.length = degree)
    (valid : Canonical p values) (lowValid : Canonical p low) :
    (run p low degree count values available lowLength).cost ≤
      (count-degree)*(degree*SchoofSubtractionRowWork.updateBudget bits+4)+1 := by
  induction count generalizing values with
  | zero => simp only [run,Nat.zero_sub,Nat.zero_mul,le_refl]
  | succ index ih =>
      by_cases step : degree ≤ index
      · have withinIndex : index < values.length := by omega
        let lead := values.get ⟨index,withinIndex⟩
        have leadValid := get_cell p values index withinIndex valid
        have fits : index-degree+low.length ≤ values.length := by rw [lowLength]; omega
        let updated := subtractIntegerRow p values low (index-degree) lead fits
        have nextAvailable : index ≤ updated.length := by rw [subtractIntegerRow_length]; omega
        have nextValid := row_canonical p positive values low (index-degree) lead fits valid
        have rowBound := SchoofSubtractionRowWork.row_cost_bound p bits positive within
          values low (index-degree) lead fits valid lowValid leadValid
        rw [lowLength] at rowBound
        have countEq : index+1-degree = (index-degree)+1 := by omega
        simp only [run,step,↓reduceDIte]
        split
        · have later := ih values (by omega) valid
          dsimp only
          rw [countEq,Nat.add_mul,Nat.one_mul]
          omega
        · have later := ih updated nextAvailable nextValid
          dsimp only
          change (run p low degree index updated nextAvailable lowLength).cost +
            SchoofSubtractionRowWork.rowCost p values low (index-degree) lead fits+3 ≤ _
          rw [countEq,Nat.add_mul,Nat.one_mul]
          omega
      · simp only [run,step,↓reduceDIte]
        omega

end Cryptopals.SchoofReductionSweepWork
