import SEAEtaLevelTrial

set_option autoImplicit false

/-! Bit-work prices for both literal trial-divisor guards and every reached
remainder, increment and stopping check. Bounds use only the original level;
they apply equally to prime acceptance and the first composite rejection. -/
namespace Cryptopals.SEAEtaLevelWork

open SchoofCrtStepWork SEAEtaLevelTrial

def guardWork (csharp : Bool) (n d : Nat) : Nat :=
  if csharp then charge n d+3 else charge d d+charge (d*d : Nat) n+3

def rejectedAdvance (csharp : Bool) (d : Nat) : Nat :=
  if csharp then charge d 1+3 else 0

def work (csharp : Bool) (n d : Nat) (two : 2 ≤ d) : Nat :=
  if entered : active csharp n d then
    guardWork csharp n d+charge n d+3+
      (if n%d=0 then rejectedAdvance csharp d else charge d 1+3+work csharp n (d+1) (by omega))
  else guardWork csharp n d
termination_by n-d
decreasing_by have := active_strict csharp n d two entered; omega

structure Priced where
  value : SEAEtaLevelTrial.Report
  work : Nat

def compute (csharp : Bool) (n d : Nat) (two : 2 ≤ d) : Priced :=
  if entered : active csharp n d then
    if n%d=0 then ⟨⟨false,some d,1,1⟩,guardWork csharp n d+charge n d+3+rejectedAdvance csharp d⟩
    else
      let later := compute csharp n (d+1) (by omega)
      ⟨⟨later.value.accepted,later.value.failure,later.value.tests+1,later.value.checks+1⟩,
        guardWork csharp n d+charge n d+3+(charge d 1+3+later.work)⟩
  else ⟨⟨true,none,0,1⟩,guardWork csharp n d⟩
termination_by n-d
decreasing_by have := active_strict csharp n d two entered; omega

def stepBudget (bits : Nat) : Nat := 5*(4*bits+1)^2+20

def trialWork (csharp : Bool) (n : Nat) : Nat :=
  charge n 2+3+(if 2 ≤ n then work csharp n 2 (by omega) else 0)

def budget (n : Nat) : Nat := (n.sqrt+1)*stepBudget (n.size+2)

theorem rejected_advance_bound (csharp : Bool) (d : Nat) : rejectedAdvance csharp d ≤ charge d 1+3 := by
  cases csharp
  · change 0 ≤ charge d 1+3
    omega
  · rfl

theorem index_bits (n d : Nat) (inside : d ≤ n+2) : d.size ≤ n.size+2 := by
  apply Nat.size_le.mpr
  have bound := Nat.lt_size_self n
  have positive : 0 < 2^n.size := by positivity
  have expanded : 2^(n.size+2)=4*2^n.size := by rw [pow_add]; ring
  rw [expanded]
  nlinarith

theorem guard_bound (csharp : Bool) (n d : Nat) (inside : d ≤ n+2) :
    guardWork csharp n d ≤ 2*(4*(n.size+2)+1)^2+3 := by
  let b := n.size+2
  have hn : n.size ≤ b := by omega
  have hd : d.size ≤ b := index_bits n d inside
  have product := product_bits d d b b hd hd
  have nd := charge_bound n d (2*b)
    (by simpa only [Int.natAbs_natCast] using hn.trans (by omega))
    (by simpa only [Int.natAbs_natCast] using hd.trans (by omega))
  have dd := charge_bound d d (2*b)
    (by simpa only [Int.natAbs_natCast] using hd.trans (by omega))
    (by simpa only [Int.natAbs_natCast] using hd.trans (by omega))
  have pn := charge_bound (d*d : Nat) n (2*b)
    (by simpa only [Int.natAbs_natCast,two_mul] using product)
    (by simpa only [Int.natAbs_natCast] using hn.trans (by omega))
  change _ ≤ 2*(4*b+1)^2+3
  have square : 2*(2*b)+1=4*b+1 := by omega
  rw [square] at nd dd pn
  cases csharp <;> simp only [guardWork,Bool.false_eq_true,↓reduceIte] <;> omega

theorem step_bound (csharp : Bool) (n d : Nat) (inside : d ≤ n+2) :
    guardWork csharp n d+charge n d+3+charge d 1+3 ≤ stepBudget (n.size+2) := by
  let b := n.size+2
  have hd : d.size ≤ b := index_bits n d inside
  have hn : n.size ≤ b := by omega
  have one : (1 : Int).natAbs.size ≤ 2*b := by
    change Nat.size 1 ≤ 2*b
    have size : Nat.size 1=1 := by decide
    omega
  have nd := charge_bound n d (2*b)
    (by simpa only [Int.natAbs_natCast] using hn.trans (by omega))
    (by simpa only [Int.natAbs_natCast] using hd.trans (by omega))
  have increment := charge_bound d 1 (2*b)
    (by simpa only [Int.natAbs_natCast] using hd.trans (by omega)) one
  have guard := guard_bound csharp n d inside
  change _ ≤ 5*(4*b+1)^2+20
  change _ ≤ 2*(4*b+1)^2+3 at guard
  have square : 2*(2*b)+1=4*b+1 := by omega
  rw [square] at nd increment
  omega

theorem complete_loop_cost (csharp : Bool) (n d : Nat) (two : 2 ≤ d)
    (inside : d ≤ n.sqrt+1) :
    work csharp n d two ≤ (n.sqrt+1-d+1)*stepBudget (n.size+2) := by
  fun_induction loop csharp n d two with
  | case1 d two entered zero =>
      have index : d ≤ n+2 := by have := Nat.sqrt_le_self n; omega
      have front := step_bound csharp n d index
      rw [work]
      simp only [entered,dite_true,zero,ite_true]
      have advance := rejected_advance_bound csharp d
      exact (by omega : guardWork csharp n d+charge n d+3+rejectedAdvance csharp d ≤ stepBudget (n.size+2)).trans
        (Nat.le_mul_of_pos_left _ (by omega))
  | case2 d two entered nonzero later ih =>
      have root := (active_root csharp n d two).mp entered
      have index : d ≤ n+2 := by have := Nat.sqrt_le_self n; omega
      have front := step_bound csharp n d index
      have tail := ih (by omega)
      have count : n.sqrt+1-d+1=(n.sqrt+1-(d+1)+1)+1 := by omega
      rw [work]
      simp only [entered,dite_true,nonzero,ite_false]
      rw [count,Nat.add_mul,Nat.one_mul]
      omega
  | case3 d two stopped =>
      have index : d ≤ n+2 := by have := Nat.sqrt_le_self n; omega
      have front := step_bound csharp n d index
      rw [work]
      simp only [stopped,dite_false]
      exact (by omega : guardWork csharp n d ≤ stepBudget (n.size+2)).trans
        (Nat.le_mul_of_pos_left _ (by omega))

theorem source_loop_cost (csharp : Bool) (n : Nat) (two : 2 ≤ n) :
    work csharp n 2 (by omega) ≤ n.sqrt*stepBudget (n.size+2) := by
  have positive : 0 < n.sqrt := Nat.sqrt_pos.mpr (by omega)
  have cost := complete_loop_cost csharp n 2 (by omega) (by omega)
  have count : n.sqrt+1-2+1=n.sqrt := by omega
  simpa only [count] using cost

theorem initial_check_cost (n : Nat) : charge n 2+3 ≤ stepBudget (n.size+2) := by
  have h := step_bound false n 2 (by omega)
  change guardWork false n 2+charge (n : Int) 2+3+charge 2 1+3 ≤ stepBudget (n.size+2) at h
  omega

theorem complete_trial_cost (csharp : Bool) (n : Nat) : trialWork csharp n ≤ budget n := by
  have first := initial_check_cost n
  by_cases two : 2 ≤ n
  · have rest := source_loop_cost csharp n two
    simp only [trialWork,two,ite_true,budget,Nat.add_mul,Nat.one_mul]
    omega
  · simp only [trialWork,two,ite_false,Nat.add_zero,budget]
    exact first.trans (Nat.le_mul_of_pos_left _ (by omega))

theorem source_test_bound (csharp : Bool) (n : Nat) :
    (loop csharp n 2 (by omega)).tests ≤ n.sqrt-1 := by
  have count := tests_bound csharp n 2 (by omega)
  omega

theorem source_check_bound (csharp : Bool) (n : Nat) (two : 2 ≤ n) :
    (loop csharp n 2 (by omega)).checks ≤ n.sqrt := by
  have positive : 0 < n.sqrt := Nat.sqrt_pos.mpr (by omega)
  have count := checks_bound csharp n 2 (by omega)
  omega

theorem value_exact (csharp : Bool) (n d : Nat) (two : 2 ≤ d) :
    (compute csharp n d two).value=loop csharp n d two := by
  fun_induction loop csharp n d two with
  | case1 d two entered zero =>
      rw [compute]
      simp only [entered,dite_true,zero,ite_true]
  | case2 d two entered nonzero later ih =>
      rw [compute]
      simp only [entered,dite_true,nonzero,ite_false]
      rw [ih]
  | case3 d two stopped =>
      rw [compute]
      simp only [stopped,dite_false]

theorem work_exact (csharp : Bool) (n d : Nat) (two : 2 ≤ d) :
    (compute csharp n d two).work=work csharp n d two := by
  fun_induction compute csharp n d two with
  | case1 d two entered zero =>
      rw [work]
      simp only [entered,dite_true,zero,ite_true]
  | case2 d two entered nonzero later ih =>
      rw [work]
      simp only [entered,dite_true,nonzero,ite_false]
      rw [← ih]
  | case3 d two stopped =>
      rw [work]
      simp only [stopped,dite_false]

theorem priced_loop_cost (csharp : Bool) (n : Nat) (two : 2 ≤ n) :
    (compute csharp n 2 (by omega)).work ≤ n.sqrt*stepBudget (n.size+2) := by
  rw [work_exact]
  exact source_loop_cost csharp n two

theorem priced_value_iff (csharp : Bool) (n : Nat) (two : 2 ≤ n) :
    (compute csharp n 2 (by omega)).value.accepted=true ↔ n.Prime := by
  rw [value_exact]
  have exact := trial_prime_iff csharp n
  simpa only [trial,two,ite_true] using exact

end Cryptopals.SEAEtaLevelWork
