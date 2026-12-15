import CheckIntervalStorage

/-!
A fixed-width arithmetic model for Euclidean floor sums. All prices
are mathematical charges. An operation on two W-bit registers costs W
for a test, addition or subtraction, W² for a product and 2 W² for a
division or remainder. Register moves, allocation and interpreter work
are outside this model. Count repeated subexpressions separately.
-/

set_option autoImplicit false

namespace Cryptopals.IntervalBitCost

open PaddingEuclidDepth47 PaddingFloorSumEuclid47
open PaddingSourceController PaddingPublicEarlyController47
open IntervalGrowth IntervalArithmetic IntervalStorage

/-- Two tests, three linear operations, three products and five divisions
    or remainders. This includes the addition of the possibly zero tail. -/
def base (w : ℕ) := (2+3)*w + 3*w^2 + 5*(2*w^2)

/-- The two arguments using the reduced affine numerator each pay one
    addition, one product and one division or remainder. -/
def descent (w : ℕ) := 2*(w + w^2 + 2*w^2)

/-- A forest with k nonempty Euclidean chains has exactly k final frames. -/
def charge (w calls k : ℕ) := calls * base w + (calls-k) * descent w

theorem single_price (w : ℕ) : charge w 1 1 = base w := by simp [charge]

theorem charge_step (w c : ℕ) :
    charge w (1+c) 1 = base w + (if c = 0 then 0 else descent w + charge w c 1) := by
  cases c with
  | zero => simp [charge]
  | succ k =>
    rw [ite_eq_right (Nat.succ_ne_zero _)]
    simp only [charge, Nat.add_sub_cancel_left, Nat.succ_sub_one]
    ring

theorem charge_add (w : ℕ) {a b k j : ℕ} (p : k ≤ a) (q : j ≤ b) :
    charge w (a+b) (k+j) = charge w a k + charge w b j := by
  unfold charge
  rw [show a+b-(k+j) = a-k+(b-j) by omega]
  ring

theorem charge_bound (w calls k : ℕ) :
    charge w calls k ≤ calls * (7*w + 19*w^2) := by
  have le := Nat.mul_le_mul_right (descent w) (Nat.sub_le calls k)
  apply (Nat.add_le_add_left le (calls*base w)).trans
  exact le_of_eq (by unfold base descent; ring)

/-- Match the recursion on the actual reduced slope to the closed price.
    The zero-divisor case is never reached from a positive divisor. -/
def cost (w c d a r : ℕ) := charge w (fastWithCalls c d a r).2 1

theorem cost_eq (w c d a r : ℕ) (pos : 0 < d) :
    cost w c d a r = base w +
      if a%d = 0 then 0 else
        descent w + cost w ((a%d*c + r%d)/d) (a%d) d ((a%d*c + r%d)%d) := by
  unfold cost
  rw [fastWithCalls_eq,depth]
  simp only [dite_eq_right pos.ne']
  rw [charge_step,fastWithCalls_eq]
  by_cases zero : a%d = 0
  · simp [zero,depth]
  · have nonzero : depth (a%d) d ≠ 0 := by
      rw [depth]
      simp only [dite_eq_right zero]
      omega
    rw [ite_eq_right nonzero,ite_eq_right zero]

theorem positive_frames (c d a r : ℕ) (pos : 0 < d) :
    1 ≤ (fastWithCalls c d a r).2 := by
  rw [fastWithCalls_eq,depth]
  simp only [dite_eq_right pos.ne']
  omega

/-- Intermediate products and values in every descendant fit, including
    the sum accumulated after recursion. All other partial products are
    nonnegative summands or subexpressions of the bounded terms. -/
theorem operands {v c d a r : ℕ} (h : Box (2^v) c d a r)
    {i m s t : ℕ} (path : Descendant c d a r i m s t) :
    let w := 3*v+2
    i < 2^w ∧ m < 2^w ∧ s < 2^w ∧ t < 2^w ∧
    i*(i-1) < 2^w ∧ s%m*i + t%m < 2^w ∧
    s/m*(i*(i-1)/2) + t/m*i < 2^w ∧ fastFloorSum i m s t < 2^w := by
  have bound := h.descendant path
  obtain ⟨_,tri,affine,acc,result⟩ := bound.local_cost
  rw [fastWithCalls_eq] at result
  change fastFloorSum i m s t ≤ 2*(2^v)^3 at result
  have high := magnitude v
  have ord := Nat.pow_le_pow_right (n := (2:ℕ)^v) (by positivity) (show 2 ≤ 3 by decide)
  have one := Nat.pow_le_pow_right (n := (2:ℕ)^v) (by positivity) (show 1 ≤ 3 by decide)
  rw [pow_one] at one
  obtain ⟨_,_,_,_,_,_⟩ := bound
  dsimp only
  omega

theorem range_price (w l u n b j k : ℕ) (pl : 0 < l) (pu : 0 < u) :
    4 ≤ frames l u n b j k ∧
    charge w (frames l u n b j k) 4 =
      cost w k l n (3*b-1) + cost w k u n (2*b+u-1) +
      cost w j l n (3*b-1) + cost w j u n (2*b+u-1) := by
  have a := positive_frames k l n (3*b-1) pl
  have c := positive_frames k u n (2*b+u-1) pu
  have e := positive_frames j l n (3*b-1) pl
  have f := positive_frames j u n (2*b+u-1) pu
  unfold frames cost
  have ac := Nat.add_le_add a c
  have ace := Nat.add_le_add ac e
  constructor
  · exact Nat.add_le_add ace f
  · rw [charge_add w ace f,charge_add w ac e,charge_add w a c]

/-- Every internal node contributes exactly four terminating chains.
    A leaf of the bisection contributes no Euclidean work. -/
theorem tree_price (w : ℕ) {l u n b j k nodes work : ℕ}
    (pl : 0 < l) (pu : 0 < u) (tree : Tree l u n b j k nodes work) :
    4*nodes ≤ work ∧ charge w work (4*nodes) ≤ work * (7*w + 19*w^2) := by
  refine ⟨?_,charge_bound _ _ _⟩
  induction tree with
  | leaf => simp
  | @branch j k x y t work gap part tail ih =>
    rw [Nat.mul_succ,Nat.add_comm]
    exact Nat.add_le_add (range_price w l u n b j _ pl pu).1 ih

/-- Joining two measured subtrees preserves the exact charge, including
    the discount for the terminal frames in both. -/
theorem tree_step_price (w : ℕ) {l u n b x y nodes work : ℕ}
    (pl : 0 < l) (pu : 0 < u) (tree : Tree l u n b x y nodes work) (j k : ℕ) :
    charge w (frames l u n b j k + work) (4*(nodes+1)) =
      charge w (frames l u n b j k) 4 + charge w work (4*nodes) := by
  rw [Nat.mul_succ,Nat.add_comm (4*nodes)]
  exact charge_add w (range_price w l u n b j k pl pu).1 (tree_price w pl pu tree).1

/-- Group frames by range, window, or selection. The result holds for
    every partition, including the empty partition on a direct return. -/
theorem partition_price (w : ℕ) (chunks : List (ℕ × ℕ)) :
    (chunks.map (fun p => charge w p.1 p.2)).sum ≤
      (chunks.map Prod.fst).sum * (7*w + 19*w^2) := by
  induction chunks with
  | nil => simp
  | cons p tail ih =>
    simp only [List.map_cons,List.sum_cons,Nat.add_mul]
    exact Nat.add_le_add (charge_bound _ _ _) ih

/-- Only the Euclidean floor sums in hybrid bisections are priced here.
    Direct probes, refinement, public powers and host overhead are separate. -/
def Priced (f : ℤ → Bool) (n b initial budget bits v price : ℕ) : Prop :=
  ∃ attempts windows ranges work,
    Visits f (2^v) bits n b (initialState b initial) budget attempts windows ranges work ∧
    ∀ chunks : List (ℕ × ℕ), (chunks.map Prod.fst).sum = work →
      (chunks.map (fun p => charge (3*v+2) p.1 p.2)).sum ≤ price

theorem priced {f : ℤ → Bool} {n e x b initial budget bits v cap price : ℕ}
    (phase : Phase f n e x b initial budget bits v cap)
    (le : cap * (7*(3*v+2) + 19*(3*v+2)^2) ≤ price) :
    Priced f n b initial budget bits v price := by
  obtain ⟨_,_,a,j,m,w,visits,_,_,_,_,_,bound⟩ := phase
  refine ⟨a,j,m,w,visits,?_⟩
  intro chunks same
  have work := partition_price (3*v+2) chunks
  rw [same] at work
  exact work.trans ((Nat.mul_le_mul_right _ bound).trans le)

theorem priced256 (f : ℤ → Bool) (n e x : ℕ) (size : 2^255 ≤ n ∧ n < 2^256)
    (initial budget : ℕ) (limit : initial+budget ≤ 2000000) :
    Phase f n e x (2^240) initial budget 242 263 937024000000 ∧
    Stored f n e x (2^240) initial budget 242 ∧
    Priced f n (2^240) initial budget 242 263 11144472455424000000 := by
  obtain ⟨phase,space,_⟩ := storage256 f n e x size initial budget limit
  exact ⟨phase,space,priced phase (by decide)⟩

theorem priced768 (f : ℤ → Bool) (n e x : ℕ) (size : 2^767 ≤ n ∧ n < 2^768)
    (initial budget : ℕ) (limit : initial+budget ≤ 2000000) :
    Phase f n e x (2^752) initial budget 754 775 9096256000000 ∧
    Stored f n e x (2^752) initial budget 754 ∧
    Priced f n (2^752) initial budget 754 775 936004196624640000000 := by
  obtain ⟨phase,space,_⟩ := storage768 f n e x size initial budget limit
  exact ⟨phase,space,priced phase (by decide)⟩

#print axioms single_price
#print axioms charge_step
#print axioms charge_add
#print axioms charge_bound
#print axioms cost_eq
#print axioms positive_frames
#print axioms operands
#print axioms range_price
#print axioms tree_price
#print axioms tree_step_price
#print axioms partition_price
#print axioms priced
#print axioms priced256
#print axioms priced768

end Cryptopals.IntervalBitCost
