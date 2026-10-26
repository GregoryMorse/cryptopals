import IntegerCoefficientMass

set_option autoImplicit false

/-! The hosts' literal trailing-zero pop loop, including exact successful
pops and loop checks. The existing low-first trim has the same result. -/
namespace Cryptopals.SchoofTrimWork

open SchoofIntBridge

theorem trim_append_nonzero (values : List Int) (last : Int) (nonzero : last ≠ 0) :
    trimIntegerHighZeros (values ++ [last]) = values ++ [last] := by
  induction values with
  | nil => simp [trimIntegerHighZeros,nonzero]
  | cons head tail ih =>
      simp only [List.cons_append,trimIntegerHighZeros,ih]
      have nonempty : tail ++ [last] ≠ [] := by simp
      simp only [nonempty,and_false,↓reduceIte]

theorem trim_fixed_of_last (values : List Int) (nonempty : values ≠ [])
    (nonzero : values.getLast nonempty ≠ 0) : trimIntegerHighZeros values = values := by
  have split := List.dropLast_append_getLast nonempty
  calc
    _ = trimIntegerHighZeros (values.dropLast ++ [values.getLast nonempty]) := congrArg _ split.symm
    _ = values.dropLast ++ [values.getLast nonempty] := trim_append_nonzero _ _ nonzero
    _ = values := split

theorem trim_drop_last_zero (values : List Int) (nonempty : values ≠ [])
    (zero : values.getLast nonempty = 0) : trimIntegerHighZeros values = trimIntegerHighZeros values.dropLast := by
  have split := List.dropLast_append_getLast nonempty
  rw [zero] at split
  exact (congrArg trimIntegerHighZeros split.symm).trans (trimIntegerHighZeros_append_zero _)

structure Report where
  values : List Int
  pops : Nat
  checks : Nat

def run (values : List Int) : Report :=
  if empty : values = [] then ⟨[],0,1⟩
  else if values.getLast empty = 0 then
    let later := run values.dropLast
    ⟨later.values,later.pops+1,later.checks+1⟩
  else ⟨values,0,1⟩
termination_by values.length
decreasing_by simp only [List.length_dropLast]; have positive := List.length_pos_iff.mpr empty; omega

theorem result_exact (values : List Int) : (run values).values = trimIntegerHighZeros values := by
  fun_induction run values with
  | case1 => rfl
  | case2 values nonempty zero later ih => exact ih.trans (trim_drop_last_zero values nonempty zero).symm
  | case3 values nonempty nonzero => exact (trim_fixed_of_last values nonempty nonzero).symm

theorem pops_exact (values : List Int) : (run values).pops + (run values).values.length = values.length := by
  fun_induction run values with
  | case1 => rfl
  | case2 values nonempty zero later ih =>
      have length := List.length_dropLast (xs := values)
      have positive := List.length_pos_iff.mpr nonempty
      dsimp only [later] at *
      omega
  | case3 => dsimp only; omega

theorem checks_exact (values : List Int) : (run values).checks = (run values).pops + 1 := by
  fun_induction run values with
  | case1 => rfl
  | case2 values nonempty zero later ih => dsimp only [later] at *; omega
  | case3 => rfl

theorem pops_bound (values : List Int) : (run values).pops ≤ values.length := by
  have count := pops_exact values
  omega

theorem checks_bound (values : List Int) : (run values).checks ≤ values.length+1 := by
  rw [checks_exact]
  have count := pops_bound values
  omega

theorem length_difference (values : List Int) :
    (run values).pops = values.length - (trimIntegerHighZeros values).length := by
  have exact := pops_exact values
  rw [result_exact] at exact
  omega

end Cryptopals.SchoofTrimWork
