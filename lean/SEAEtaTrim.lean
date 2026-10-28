import SchoofTrimWork
import SEASeriesReductionWork

set_option autoImplicit false

/-! Final eta coefficient normalization. Python pops trailing zero cells;
C# decrements a length and copies that prefix. Both are the same canonical
integer row. The final reversal changes Newton stage to low-first X degree,
while the coefficient order inside each row is preserved. -/
namespace Cryptopals.SEAEtaTrim

open SchoofIntBridge SEASeriesReductionWork

def trim (values : List Int) : List Int := (SchoofTrimWork.run values).values

def csharpLength (values : List Int) : Nat → Nat
  | 0 => 0
  | count+1 => if values.getD count 0=0 then csharpLength values count else count+1

def csharp (values : List Int) : List Int := values.take (csharpLength values values.length)

def rows (values : List (List Int)) : List (List Int) := (values.map trim).reverse

theorem trim_exact (values : List Int) : trim values=trimIntegerHighZeros values :=
  SchoofTrimWork.result_exact values

theorem csharp_length_bound (values : List Int) (count : Nat) : csharpLength values count ≤ count := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [csharpLength]
      split <;> omega

theorem csharp_prefix (values : List Int) (count : Nat) (inside : count ≤ values.length) :
    values.take (csharpLength values count)=trimIntegerHighZeros (values.take count) := by
  induction count with
  | zero => rfl
  | succ count ih =>
      have before : count < values.length := by omega
      have cell := List.getD_eq_getElem values 0 before
      rw [csharpLength]
      by_cases zero : values.getD count 0=0
      · rw [ite_eq_left zero,ih (by omega),List.take_succ_eq_append_getElem before,← cell,zero,
          trimIntegerHighZeros_append_zero]
      · rw [ite_eq_right zero,List.take_succ_eq_append_getElem before]
        exact (SchoofTrimWork.trim_append_nonzero (values.take count) values[count]
          (by rw [← cell]; exact zero)).symm

theorem host_value_agreement (values : List Int) : csharp values=trim values := by
  have exact := csharp_prefix values values.length (le_refl _)
  rw [List.take_length] at exact
  exact exact.trans (trim_exact values).symm

theorem coefficient_preserved (values : List Int) (n : Nat) : (trim values).getD n 0=values.getD n 0 := by
  rw [trim_exact]
  induction values generalizing n with
  | nil => rfl
  | cons head tail ih =>
      rw [trimIntegerHighZeros]
      split_ifs with removed
      · cases n with
        | zero => simpa only [List.getD_nil,List.getD_cons_zero] using removed.1.symm
        | succ n =>
            have cell := ih n
            rw [removed.2,List.getD_nil] at cell
            simpa only [List.getD_nil,List.getD_cons_succ] using cell
      · cases n with
        | zero => rfl
        | succ n => exact ih n

theorem length_bound (values : List Int) : (trim values).length ≤ values.length := by
  rw [trim_exact]
  exact trimIntegerHighZeros_length_le values

theorem trim_prefix (values : List Int) : trim values=values.take (trim values).length := by
  rw [trim_exact]
  induction values with
  | nil => rfl
  | cons head tail ih =>
      rw [trimIntegerHighZeros]
      split_ifs
      · rfl
      · simp only [List.length_cons,List.take_succ_cons]
        exact congrArg (List.cons head) ih

theorem idempotent (values : List Int) : trim (trim values)=trim values := by
  simp only [trim_exact,trimIntegerHighZeros_idempotent]

theorem empty_iff (values : List Int) : trim values=[] ↔ ∀ n,values.getD n 0=0 := by
  constructor
  · intro empty n
    rw [← coefficient_preserved values n,empty,List.getD_nil]
  · intro all
    rw [trim_exact]
    induction values with
    | nil => rfl
    | cons head tail ih =>
        have first : head=0 := by simpa only [List.getD_cons_zero] using all 0
        have later : ∀ n,tail.getD n 0=0 := fun n => by
          simpa only [List.getD_cons_succ] using all (n+1)
        simp only [trimIntegerHighZeros,first,ih later,and_self,ite_true]

theorem bounds_preserved (values : List Int) (bits : Nat) (bounded : Bounded values bits) :
    Bounded (trim values) bits := by
  intro value member
  rw [trim_exact] at member
  exact bounded value (trimIntegerHighZeros_mem values value member)

theorem pop_prefix (values : List Int) :
    values.take (values.length-(SchoofTrimWork.run values).pops)=trim values := by
  have count := SchoofTrimWork.pops_exact values
  change _+(trim values).length=values.length at count
  have same : values.length-(SchoofTrimWork.run values).pops=(trim values).length := by omega
  rw [same,← trim_prefix]

theorem rows_length (values : List (List Int)) : (rows values).length=values.length := by
  simp only [rows,List.length_reverse,List.length_map]

theorem reverse_row (values : List (List Int)) (i : Nat) (inside : i < values.length) :
    (rows values).getD i []=trim (values.getD (values.length-1-i) []) := by
  have out : i < (rows values).length := by rw [rows_length]; exact inside
  have back : values.length-1-i < values.length := by omega
  rw [List.getD_eq_getElem _ _ out,List.getD_eq_getElem _ _ back]
  simp only [rows,List.getElem_reverse,List.length_map,List.getElem_map]

theorem reversed_coefficient (values : List (List Int)) (i n : Nat) (inside : i < values.length) :
    ((rows values).getD i []).getD n 0=(values.getD (values.length-1-i) []).getD n 0 := by
  rw [reverse_row values i inside,coefficient_preserved]

theorem reversed_width (values : List (List Int)) (i : Nat) (inside : i < values.length) :
    ((rows values).getD i []).length ≤ (values.getD (values.length-1-i) []).length := by
  rw [reverse_row values i inside]
  exact length_bound _

end Cryptopals.SEAEtaTrim
