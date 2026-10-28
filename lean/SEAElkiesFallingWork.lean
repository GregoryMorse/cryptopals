import SEAFieldScalarWork
import Mathlib.Data.Nat.Factorial.Basic

set_option autoImplicit false

/-! The ascending k loop multiplies the signed coefficient by i-k before
any modular reduction. All prefix heights and prices use the original
coefficient height and index bounds, not a measured resulting coefficient. -/
namespace Cryptopals.SEAElkiesFallingWork

open SchoofCrtStepWork

def product (index start : Nat) : Nat → Nat
  | 0 => 1
  | count+1 => (index-start)*product index (start+1) count

theorem product_desc_factorial (index start count : Nat) :
    product index start count = (index-start).descFactorial count := by
  induction count generalizing start with
  | zero => rfl
  | succ count ih =>
      rw [product,ih]
      have difference : index-(start+1)=(index-start)-1 := by omega
      rw [difference]
      cases size : index-start with
      | zero => simp only [Nat.zero_mul, Nat.zero_descFactorial_succ]
      | succ n => simp only [Nat.add_sub_cancel, Nat.succ_descFactorial_succ]

theorem initial_product (index count : Nat) : product index 0 count = index.descFactorial count := by
  simpa only [Nat.sub_zero] using product_desc_factorial index 0 count

theorem beyond_degree_zero (index count : Nat) (beyond : index < count) : product index 0 count = 0 := by
  rw [initial_product]
  exact Nat.descFactorial_of_lt beyond

theorem source_factor (index start stop : Nat) (reached : start < stop) (within : stop ≤ index) :
    ((index-start : Nat) : Int) = (index : Int)-start ∧ 0 < index-start := by
  exact ⟨Int.natCast_sub (by omega),by omega⟩

structure Report where
  value : Int
  work : Nat
  multiplications : Nat

def run (index stop : Nat) : Nat → Nat → Int → Report
  | 0,start,value => ⟨value,charge start stop+1,0⟩
  | count+1,start,value =>
      let later := run index stop count (start+1) (value*(index-start : Nat))
      ⟨later.value,charge start stop+charge index start+charge value (index-start : Nat)+
        charge start 1+6+later.work,later.multiplications+1⟩

theorem value_erasure (index stop count start : Nat) (value : Int) :
    (run index stop count start value).value = value*(product index start count : Nat) := by
  induction count generalizing start value with
  | zero => simp only [run,product,Nat.cast_one,mul_one]
  | succ count ih =>
      change (run index stop count (start+1) (value*(index-start : Nat))).value = _
      rw [ih,product,Nat.cast_mul,mul_assoc]

theorem multiplications_exact (index stop count start : Nat) (value : Int) :
    (run index stop count start value).multiplications = count := by
  induction count generalizing start value with
  | zero => rfl
  | succ count ih => simp only [run,ih]

def unitBudget (widthBits valueBits : Nat) : Nat :=
  4*(2*(valueBits+widthBits+2)+1)^2+6

def terminalBudget (widthBits : Nat) : Nat := (2*widthBits+1)^2+1

theorem unit_budget_mono (widthBits left right : Nat) (le : left ≤ right) :
    unitBudget widthBits left ≤ unitBudget widthBits right := by
  unfold unitBudget
  gcongr

theorem reached_step_cost (index stop start width bits : Nat) (value : Int)
    (hi : index ≤ width) (hs : start ≤ width) (ht : stop ≤ width)
    (bounded : value.natAbs.size ≤ bits) :
    charge start stop+charge index start+charge value (index-start : Nat)+charge start 1+6 ≤
      unitBudget width.size bits := by
  let cap := bits+width.size+2
  have indexBits : (index : Int).natAbs.size ≤ cap := by
    simp only [Int.natAbs_natCast]; exact (Nat.size_le_size hi).trans (by dsimp only [cap]; omega)
  have startBits : (start : Int).natAbs.size ≤ cap := by
    simp only [Int.natAbs_natCast]; exact (Nat.size_le_size hs).trans (by dsimp only [cap]; omega)
  have stopBits : (stop : Int).natAbs.size ≤ cap := by
    simp only [Int.natAbs_natCast]; exact (Nat.size_le_size ht).trans (by dsimp only [cap]; omega)
  have factorBits : ((index-start : Nat) : Int).natAbs.size ≤ cap := by
    simp only [Int.natAbs_natCast]
    exact (Nat.size_le_size ((Nat.sub_le _ _).trans hi)).trans (by dsimp only [cap]; omega)
  have valueBits : value.natAbs.size ≤ cap := bounded.trans (by dsimp only [cap]; omega)
  have oneBits : (1 : Int).natAbs.size ≤ cap := by
    have one : (1 : Int).natAbs.size=1 := by decide
    rw [one]; dsimp only [cap]; omega
  have condition := charge_bound start stop cap startBits stopBits
  have subtraction := charge_bound index start cap indexBits startBits
  have multiplication := charge_bound value (index-start : Nat) cap valueBits factorBits
  have increment := charge_bound start 1 cap startBits oneBits
  unfold unitBudget
  dsimp only [cap] at *
  omega

theorem run_bounds (index stop start count width inputBits : Nat) (value : Int)
    (hi : index ≤ width) (ht : stop ≤ width) (aligned : start+count=stop)
    (bounded : value.natAbs.size ≤ inputBits) :
    (run index stop count start value).value.natAbs.size ≤ inputBits+count*width.size ∧
      (run index stop count start value).work ≤
        count*unitBudget width.size (inputBits+count*width.size)+terminalBudget width.size := by
  induction count generalizing start inputBits value with
  | zero =>
      have startBits : (start : Int).natAbs.size ≤ width.size := by
        simp only [Int.natAbs_natCast]; exact Nat.size_le_size (by omega)
      have stopBits : (stop : Int).natAbs.size ≤ width.size := by
        simp only [Int.natAbs_natCast]; exact Nat.size_le_size ht
      have terminal := charge_bound start stop width.size startBits stopBits
      simp only [run,Nat.zero_mul,Nat.add_zero,Nat.zero_add,terminalBudget]
      exact ⟨bounded,by omega⟩
  | succ count ih =>
      have factorBits : ((index-start : Nat) : Int).natAbs.size ≤ width.size := by
        simp only [Int.natAbs_natCast]; exact Nat.size_le_size ((Nat.sub_le _ _).trans hi)
      have multiplied := signed_product_bits value (index-start : Nat) inputBits width.size bounded factorBits
      have later := ih (start+1) (inputBits+width.size) (value*(index-start : Nat)) (by omega) multiplied
      have total : inputBits+width.size+count*width.size=inputBits+(count+1)*width.size := by ring
      rw [total] at later
      have step := reached_step_cost index stop start width inputBits value hi (by omega) ht bounded
      have larger := unit_budget_mono width.size inputBits (inputBits+(count+1)*width.size) (by omega)
      change (run index stop count (start+1) (value*(index-start : Nat))).value.natAbs.size ≤ _ ∧ _
      refine ⟨later.1,?_⟩
      change charge start stop+charge index start+charge value (index-start : Nat)+charge start 1+6+
        (run index stop count (start+1) (value*(index-start : Nat))).work ≤ _
      rw [Nat.add_mul,Nat.one_mul]
      omega

def compute (index count : Nat) (value : Int) : Report :=
  let done := run index count count 0 value
  {done with work := charge count 0+2+done.work}

def budget (width inputBits count : Nat) : Nat :=
  (width.size+1)^2+2+count*unitBudget width.size (inputBits+count*width.size)+terminalBudget width.size

theorem compute_value (index count : Nat) (value : Int) :
    (compute index count value).value = value*(index.descFactorial count : Nat) := by
  change (run index count count 0 value).value = _
  rw [value_erasure,initial_product]

theorem compute_bits (index count width inputBits : Nat) (value : Int)
    (hi : index ≤ width) (hc : count ≤ width) (bounded : value.natAbs.size ≤ inputBits) :
    (compute index count value).value.natAbs.size ≤ inputBits+count*width.size :=
  (run_bounds index count 0 count width inputBits value hi hc (by omega) bounded).1

theorem complete_cost (index count width inputBits : Nat) (value : Int)
    (hi : index ≤ width) (hc : count ≤ width) (bounded : value.natAbs.size ≤ inputBits) :
    (compute index count value).work ≤ budget width inputBits count := by
  have body := (run_bounds index count 0 count width inputBits value hi hc (by omega) bounded).2
  have setup := SchoofSubtractionRowWork.charge_of_sizes count 0 width.size 0
    (by simpa only [Int.natAbs_natCast] using Nat.size_le_size hc) (by decide)
  change charge count 0 ≤ (width.size+0+1)^2 at setup
  simp only [Nat.add_zero] at setup
  change charge count 0+2+(run index count count 0 value).work ≤ _
  unfold budget
  omega

theorem compute_counts (index count : Nat) (value : Int) :
    (compute index count value).multiplications=count :=
  multiplications_exact index count count 0 value

end Cryptopals.SEAElkiesFallingWork
