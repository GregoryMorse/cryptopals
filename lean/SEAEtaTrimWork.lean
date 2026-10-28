import SEAEtaTrim

set_option autoImplicit false

/-! Complete final row-scan and copy work. A shrinking prefix models both
Python's in-place pops and C#'s retained length. Copy prices conservatively
allow a capacity move at every emitted cell. The public budget uses only
the incoming width and a separately derived coefficient-height envelope. -/
namespace Cryptopals.SEAEtaTrimWork

open SchoofCrtStepWork SEASeriesReductionWork

def guardWork (count : Nat) : Nat := charge count 0+3
def headWork (values : List Int) (n : Nat) : Nat :=
  guardWork (n+1)+charge (n+1 : Nat) 1+charge (values.getD n 0) 0+5
def updateWork (count : Nat) : Nat := charge count 1+3

structure Scan where
  remaining : Nat
  pops : Nat
  checks : Nat
  work : Nat

def scan (values : List Int) : Nat → Scan
  | 0 => ⟨0,0,1,guardWork 0⟩
  | n+1 =>
      if values.getD n 0=0 then
        let later := scan values n
        ⟨later.remaining,later.pops+1,later.checks+1,
          headWork values n+updateWork (n+1)+later.work⟩
      else ⟨n+1,0,1,headWork values n⟩

def copyWork (values : List Int) : Nat → Nat
  | 0 => 1
  | n+1 => copyWork values n+(n+1)*((values.getD n 0).natAbs.size+1)+charge (n+1 : Nat) 1+6

structure Report where
  values : List Int
  remaining : Nat
  pops : Nat
  checks : Nat
  work : Nat

def compute (values : List Int) : Report :=
  let checked := scan values values.length
  ⟨values.take checked.remaining,checked.remaining,checked.pops,checked.checks,
    checked.work+copyWork values checked.remaining+8⟩

def unitBound (bits indexBits : Nat) : Nat := (2*(bits+indexBits+2)+1)^2
def stepBudget (bits indexBits : Nat) : Nat := 5*unitBound bits indexBits+20
def copyBudget (width bits : Nat) : Nat :=
  width*(width*(bits+1)+unitBound bits width.size+6)+1
def budget (width bits : Nat) : Nat :=
  (width+1)*stepBudget bits width.size+copyBudget width bits+8

theorem remaining_exact (values : List Int) (count : Nat) :
    (scan values count).remaining=SEAEtaTrim.csharpLength values count := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [scan,SEAEtaTrim.csharpLength]
      split
      · exact ih
      · rfl

theorem count_exact (values : List Int) (count : Nat) :
    (scan values count).pops+(scan values count).remaining=count := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [scan]
      split <;> dsimp only <;> omega

theorem checks_exact (values : List Int) (count : Nat) :
    (scan values count).checks=(scan values count).pops+1 := by
  induction count with
  | zero => rfl
  | succ count ih =>
      rw [scan]
      split
      · dsimp only
        omega
      · rfl

theorem remaining_bound (values : List Int) (count : Nat) : (scan values count).remaining ≤ count := by
  have count := count_exact values count
  omega

theorem values_exact (values : List Int) : (compute values).values=SEAEtaTrim.trim values := by
  change values.take (scan values values.length).remaining=_
  rw [remaining_exact]
  exact SEAEtaTrim.host_value_agreement values

theorem coefficient_preserved (values : List Int) (n : Nat) :
    (compute values).values.getD n 0=values.getD n 0 := by
  rw [values_exact,SEAEtaTrim.coefficient_preserved]

theorem width_bound (values : List Int) : (compute values).values.length ≤ values.length := by
  rw [values_exact]
  exact SEAEtaTrim.length_bound values

theorem source_counts (values : List Int) :
    (compute values).pops+(compute values).values.length=values.length ∧
      (compute values).checks=(compute values).pops+1 := by
  have count := count_exact values values.length
  have bound := remaining_bound values values.length
  constructor
  · simp only [compute,List.length_take,Nat.min_eq_left bound]
    exact count
  · exact checks_exact values values.length

theorem step_bound (values : List Int) (bits n : Nat) (bounded : Bounded values bits)
    (inside : n < values.length) :
    headWork values n+updateWork (n+1) ≤ stepBudget bits values.length.size := by
  let b := bits+values.length.size+2
  have index : (n+1).size ≤ b := (Nat.size_le_size (show n+1 ≤ values.length by omega)).trans (by omega)
  have coefficient : (values.getD n 0).natAbs.size ≤ b := (getD_bits values bits n bounded).trans (by omega)
  have zero : (0 : Int).natAbs.size ≤ b := by simp only [Int.natAbs_zero,Nat.size_zero,Nat.zero_le]
  have one : (1 : Int).natAbs.size ≤ b := by
    have size : (1 : Int).natAbs.size=1 := by decide
    omega
  have first := charge_bound (n+1 : Nat) 0 b (by simpa only [Int.natAbs_natCast] using index) zero
  have address := charge_bound (n+1 : Nat) 1 b (by simpa only [Int.natAbs_natCast] using index) one
  have cell := charge_bound (values.getD n 0) 0 b coefficient zero
  change headWork values n+updateWork (n+1) ≤ 5*(2*b+1)^2+20
  dsimp only [headWork,guardWork,updateWork]
  omega

theorem scan_cost (values : List Int) (bits count : Nat) (bounded : Bounded values bits)
    (inside : count ≤ values.length) :
    (scan values count).work ≤ (count+1)*stepBudget bits values.length.size := by
  induction count with
  | zero =>
      have base : guardWork 0=4 := by decide
      simp only [scan,Nat.zero_add,Nat.one_mul,base,stepBudget]
      omega
  | succ count ih =>
      have front := step_bound values bits count bounded (by omega)
      have later := ih (by omega)
      rw [scan]
      split <;> dsimp only
      · rw [show count+1+1=(count+1)+1 by omega,Nat.add_mul,Nat.one_mul]
        omega
      · exact (by omega : headWork values count ≤ stepBudget bits values.length.size).trans
          (Nat.le_mul_of_pos_left _ (by omega))

theorem copy_cost (values : List Int) (bits count : Nat) (bounded : Bounded values bits)
    (inside : count ≤ values.length) :
    copyWork values count ≤ count*(values.length*(bits+1)+unitBound bits values.length.size+6)+1 := by
  induction count with
  | zero => simp only [copyWork,Nat.zero_mul,Nat.zero_add,le_refl]
  | succ count ih =>
      have later := ih (by omega)
      have value := getD_bits values bits count bounded
      have scaled := Nat.mul_le_mul (show count+1 ≤ values.length by omega) (show (values.getD count 0).natAbs.size+1 ≤ bits+1 by omega)
      let b := bits+values.length.size+2
      have index : (count+1).size ≤ b := (Nat.size_le_size (show count+1 ≤ values.length by omega)).trans (by omega)
      have one : (1 : Int).natAbs.size ≤ b := by
        have size : (1 : Int).natAbs.size=1 := by decide
        omega
      have next := charge_bound (count+1 : Nat) 1 b (by simpa only [Int.natAbs_natCast] using index) one
      change charge (count+1 : Nat) 1 ≤ unitBound bits values.length.size at next
      let cap := values.length*(bits+1)+unitBound bits values.length.size+6
      change copyWork values count ≤ count*cap+1 at later
      change copyWork values (count+1) ≤ (count+1)*cap+1
      rw [copyWork]
      calc
        _ ≤ (count*cap+1)+values.length*(bits+1)+unitBound bits values.length.size+6 := by omega
        _ = (count+1)*cap+1 := by dsimp only [cap]; ring

theorem complete_cost (values : List Int) (bits : Nat) (bounded : Bounded values bits) :
    (compute values).work ≤ budget values.length bits := by
  have scanning := scan_cost values bits values.length bounded (le_refl _)
  have remaining := remaining_bound values values.length
  have copying := copy_cost values bits (scan values values.length).remaining bounded remaining
  have count := Nat.mul_le_mul_right (values.length*(bits+1)+unitBound bits values.length.size+6) remaining
  dsimp only [compute,budget,copyBudget]
  omega

theorem bounds_preserved (values : List Int) (bits : Nat) (bounded : Bounded values bits) :
    Bounded (compute values).values bits := by
  rw [values_exact]
  exact SEAEtaTrim.bounds_preserved values bits bounded

end Cryptopals.SEAEtaTrimWork
