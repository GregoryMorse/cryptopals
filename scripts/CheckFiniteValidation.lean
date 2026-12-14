import Mathlib.Basic.Real.Basic
import Mathlib.Data.Nat.Choose.Sum
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Positivity
import Mathlib.Tactic.Ring
import Mathlib.Tactic.FieldSimp

/-! Exact one-sided coverage for a fixed-size finite experiment.
The observations can conservatively overcount failures. The two
experiments may be dependent. No approximation to a tail is used. -/

set_option autoImplicit false

namespace Cryptopals.FiniteValidation
open Finset
noncomputable section

/-- Probability of exactly i failures, extended by zero beyond n. -/
def term (p : ℝ) (n i : ℕ) := (n.choose i : ℝ) * p^i * (1-p)^(n-i)

def cdf (p : ℝ) (n k : ℕ) := ∑ i ∈ range (k+1), term p n i

private theorem next (p : ℝ) (n i : ℕ) :
    term p (n+1) (i+1) = (1-p) * term p n (i+1) + p * term p n i := by
  unfold term
  rw [Nat.choose_succ_succ, Nat.cast_add, Nat.add_sub_add_right, pow_succ p]
  by_cases h : i < n
  · rw [show n-i = n-(i+1)+1 by omega, pow_succ]
    ring
  · rw [Nat.choose_eq_zero_of_lt (show n < i + 1 by omega), Nat.cast_zero]
    ring

private theorem first (p : ℝ) (n : ℕ) :
    term p (n+1) 0 = (1-p) * term p n 0 := by
  simp [term, pow_succ, mul_comm]

theorem recurrence (p : ℝ) (n k : ℕ) :
    cdf p (n+1) (k+1) = (1-p) * cdf p n (k+1) + p * cdf p n k := by
  unfold cdf
  rw [sum_range_succ' _ (k+1), sum_range_succ' (term p n) (k+1)]
  simp only [next, first, sum_add_distrib, ← mul_sum]
  ring

private theorem at_zero (p : ℝ) (n : ℕ) :
    cdf p (n+1) 0 = (1-p) * cdf p n 0 := by simp [cdf, first]

private theorem no_draws (p : ℝ) (k : ℕ) : cdf p 0 k = 1 := by
  unfold cdf
  rw [sum_eq_single 0]
  · simp [term]
  · intro i _ ne
    simp [term, Nat.choose_eq_zero_of_lt (Nat.pos_of_ne_zero ne)]
  · simp

private theorem nonneg {p : ℝ} (hp : 0 ≤ p) (hp1 : p ≤ 1) (n k : ℕ) :
    0 ≤ cdf p n k := by
  have pos := sub_nonneg.mpr hp1
  unfold cdf term
  exact sum_nonneg (fun _ _ => by positivity)

theorem cdf_mono {p : ℝ} (hp : 0 ≤ p) (hp1 : p ≤ 1) (n : ℕ) :
    Monotone (cdf p n) := by
  have pos := sub_nonneg.mpr hp1
  apply monotone_nat_of_le_succ
  intro k
  unfold cdf
  rw [sum_range_succ _ (k+1)]
  exact le_add_of_nonneg_right (by unfold term; positivity)

theorem cdf_antitone {p q : ℝ} (hp : 0 ≤ p) (hpq : p ≤ q) (hq : q ≤ 1) (n k : ℕ) :
    cdf q n k ≤ cdf p n k := by
  have hp1 := hpq.trans hq
  induction n generalizing k with
  | zero => simp [no_draws]
  | succ n ih =>
    cases k with
    | zero =>
      rw [at_zero, at_zero]
      exact mul_le_mul (sub_le_sub_left hpq _) (ih 0)
        (nonneg (hp.trans hpq) hq n 0) (sub_nonneg.mpr hp1)
    | succ k =>
      rw [recurrence, recurrence]
      have h := cdf_mono hp hp1 n (Nat.le_succ k)
      have t := mul_nonneg (sub_nonneg.mpr hpq) (sub_nonneg.mpr h)
      have a := mul_le_mul_of_nonneg_left (ih (k+1)) (sub_nonneg.mpr hq)
      have b := mul_le_mul_of_nonneg_left (ih k) (hp.trans hpq)
      linarith only [a,b,t]

/-- All arithmetic in a published endpoint can be checked with integers. -/
def numerator (a d n k : ℕ) :=
  ∑ i ∈ range (k+1), n.choose i * a^i * (d-a)^(n-i)

theorem integer_tail {a d n k : ℕ} (ad : a ≤ d) (hd : 0 < d) (hk : k ≤ n) :
    cdf ((a : ℝ) / d) n k * (d : ℝ)^n = numerator a d n k := by
  have pos : (0 : ℝ) < d := by exact_mod_cast hd
  unfold cdf numerator
  rw [sum_mul, Nat.cast_sum]
  apply sum_congr rfl
  intro i hi
  have bound : i ≤ n := (Nat.le_of_lt_succ (mem_range.mp hi)).trans hk
  have powers : (d : ℝ)^n = (d : ℝ)^i * (d : ℝ)^(n-i) := by
    rw [← pow_add, Nat.add_sub_of_le bound]
  have sub : (1:ℝ) - a / (d : ℝ) = ((d:ℝ)-a)/d := by
    rw [sub_div, div_self pos.ne']
  unfold term
  push_cast [Nat.cast_sub ad]
  rw [powers, sub, div_pow, div_pow]
  field_simp

def Certified (n k a : ℕ) : Prop :=
  a = 1000000 ∨ (a ≤ 1000000 ∧ k ≤ n ∧
    40 * numerator a 1000000 n k ≤ 1000000 ^ n)

def endpoint (a : ℕ) : ℝ := (a : ℝ) / 1000000

/-- Whenever the reported bound underestimates p, even the true count's
    lower tail is at most 1/40. A larger observed count is conservative. -/
theorem missed {n k observed a : ℕ} {p : ℝ} (hp : 0 ≤ p) (hp1 : p ≤ 1)
    (conservative : k ≤ observed) (cert : Certified n observed a)
    (under : endpoint a < p) : cdf p n k ≤ 1 / 40 := by
  rcases cert with rfl | ⟨le,small,h⟩
  · norm_num [endpoint] at under
    linarith
  have tail := integer_tail le (by decide) small
  norm_num only [Nat.cast_ofNat] at tail
  have num : (40 : ℝ) * (numerator a 1000000 n observed : ℝ) ≤ (1000000 : ℝ)^n := by
    exact_mod_cast h
  rw [← tail] at num
  refine (cdf_mono hp hp1 n conservative).trans ?_
  refine (cdf_antitone (p := endpoint a) (by unfold endpoint; positivity)
    under.le hp1 n observed).trans ?_
  apply le_of_mul_le_mul_right _ (show (0:ℝ) < (1000000:ℝ)^n by positivity)
  unfold endpoint
  linarith only [num]

variable {Ω : Type} [Fintype Ω]

def mass (w : Ω → ℝ) (s : Finset Ω) := ∑ x ∈ s, w x

def count (bad : ℕ → Ω → Bool) : ℕ → Ω → ℕ
  | 0, _ => 0
  | n+1, x => count bad n x + if bad n x then 1 else 0

def atMost (bad : ℕ → Ω → Bool) (n k : ℕ) :=
  univ.filter fun x => count bad n x ≤ k

/-- Sufficient independence assumption. The next outcome has failure
    probability p even on every previous count prefix of positive mass.
    There is no assumption about individual operations within a trial. -/
structure TrialLaw (w : Ω → ℝ) (bad : ℕ → Ω → Bool) (p : ℝ) (n : ℕ) : Prop where
  nonnegative : ∀ x, 0 ≤ w x
  total : mass w univ = 1
  lo : 0 ≤ p
  hi : p ≤ 1
  fresh : ∀ i < n, ∀ k,
    mass w ((atMost bad i k).filter (fun x => bad i x)) = p * mass w (atMost bad i k)

variable {w : Ω → ℝ} {bad : ℕ → Ω → Bool} {p : ℝ} {n : ℕ}

private theorem split_step (law : TrialLaw w bad p n) (i : ℕ) (hi : i < n) (k : ℕ) :
    mass w (atMost bad (i+1) k) =
      (1-p) * mass w (atMost bad i k) +
      (if k = 0 then 0 else p * mass w (atMost bad i (k-1))) := by
  let hit := fun x => bad i x = true
  have split (s : Finset Ω) :
      mass w (s.filter hit) + mass w (s.filter (fun x => ¬hit x)) = mass w s :=
    sum_filter_add_sum_filter_not s hit w
  have pass : (atMost bad (i+1) k).filter (fun x => ¬hit x) =
      (atMost bad i k).filter (fun x => ¬hit x) := by
    ext x
    simp only [atMost, mem_filter, mem_univ, true_and]
    cases h : bad i x <;> simp [count, hit, h]
  have fail : mass w ((atMost bad (i+1) k).filter hit) =
      if k = 0 then 0 else p * mass w (atMost bad i (k-1)) := by
    cases k with
    | zero =>
      have empty : (atMost bad (i+1) 0).filter hit = ∅ := by
        ext x
        simp only [atMost, mem_filter, mem_univ, true_and]
        cases h : bad i x <;> simp [count, hit, h]
      simp [empty, mass]
    | succ k =>
      have prev : (atMost bad (i+1) (k+1)).filter hit = (atMost bad i k).filter hit := by
        ext x
        simp only [atMost, mem_filter, mem_univ, true_and]
        cases h : bad i x <;> simp [count, hit, h]
      rw [prev]
      simpa only [Nat.succ_ne_zero, ite_false, Nat.add_sub_cancel] using law.fresh i hi k
  rw [← split (atMost bad (i+1) k), pass, fail]
  have s := split (atMost bad i k)
  have f : mass w ((atMost bad i k).filter hit) = p * mass w (atMost bad i k) :=
    law.fresh i hi k
  linarith only [s, f]

theorem count_law (law : TrialLaw w bad p n) (i : ℕ) (hi : i ≤ n) (k : ℕ) :
    mass w (atMost bad i k) = cdf p i k := by
  induction i generalizing k with
  | zero =>
    rw [no_draws]
    simpa [atMost, count] using law.total
  | succ i ih =>
    rw [split_step law i hi k, ih (by omega), ih (by omega)]
    cases k with
    | zero => simp [at_zero]
    | succ k => simp [recurrence]

def missedEvent (report : Ω → ℕ) (p : ℝ) : Finset Ω :=
  univ.filter fun x => endpoint (report x) < p

/-- This covers a data-dependent choice of endpoint and arbitrary
    upward censoring of the observed count. The sample size is fixed. -/
theorem one_sided (law : TrialLaw w bad p n) (observed report : Ω → ℕ)
    (over : ∀ x, count bad n x ≤ observed x)
    (cert : ∀ x, Certified n (observed x) (report x)) :
    mass w (missedEvent report p) ≤ 1/40 := by
  by_cases h : (missedEvent report p).Nonempty
  · obtain ⟨x, hx, largest⟩ := exists_max_image _ (count bad n) h
    have included : missedEvent report p ⊆ atMost bad n (count bad n x) :=
      fun y hy => mem_filter.mpr ⟨mem_univ _, largest y hy⟩
    have le : mass w (missedEvent report p) ≤ mass w (atMost bad n (count bad n x)) :=
      sum_le_sum_of_subset_of_nonneg included (fun y _ _ => law.nonnegative y)
    rw [count_law law n le_rfl] at le
    exact le.trans (missed law.lo law.hi (over x) (cert x) (mem_filter.mp hx).2)
  · rw [not_nonempty_iff_eq_empty.mp h]
    norm_num [mass]

/-- Joint error control does not require independence across groups. -/
theorem simultaneous [DecidableEq Ω] {bad' : ℕ → Ω → Bool} {q : ℝ} {m : ℕ}
    (law : TrialLaw w bad p n) (law' : TrialLaw w bad' q m)
    (a b r s : Ω → ℕ) (over : ∀ x, count bad n x ≤ a x)
    (over' : ∀ x, count bad' m x ≤ b x)
    (cert : ∀ x, Certified n (a x) (r x)) (cert' : ∀ x, Certified m (b x) (s x)) :
    mass w (missedEvent r p ∪ missedEvent s q) ≤ 1/20 := by
  have h := one_sided law a r over cert
  have k := one_sided law' b s over' cert'
  have inter : 0 ≤ mass w (missedEvent r p ∩ missedEvent s q) :=
    sum_nonneg (fun x _ => law.nonnegative x)
  have add : mass w (missedEvent r p ∪ missedEvent s q) +
      mass w (missedEvent r p ∩ missedEvent s q) =
      mass w (missedEvent r p) + mass w (missedEvent s q) := sum_union_inter
  linarith only [add, inter, h, k]

private instance (n k a : ℕ) : Decidable (Certified n k a) := by
  unfold Certified
  infer_instance

private theorem available (n k : ℕ) : ∃ a : ℕ, Certified n k a := ⟨1000000, Or.inl rfl⟩

/-- The predeclared rule, with endpoint one available on every outcome. -/
def upper (n k : ℕ) := Nat.find (available n k)

theorem upper_certified (n k : ℕ) : Certified n k (upper n k) :=
  Nat.find_spec (available n k)

private theorem zero_endpoint (n a : ℕ) (pos : 0 < a) (le : a < 1000000)
    (passes : 40 * (1000000-a)^n ≤ 1000000^n)
    (minimal : 1000000^n < 40 * (1000000-(a-1))^n) : upper n 0 = a := by
  have candidate : Certified n 0 a := Or.inr ⟨le.le, Nat.zero_le _,
    by simpa [numerator] using passes⟩
  apply le_antisymm (Nat.find_min' (available n 0) candidate)
  by_contra! h
  change upper n 0 < a at h
  have lower := Nat.pow_le_pow_left (show 1000000-(a-1) ≤ 1000000-upper n 0 by omega) n
  rcases upper_certified n 0 with eq | ⟨_,_,cert⟩
  · omega
  · simp [numerator] at cert
    exact (not_le_of_gt minimal) ((Nat.mul_le_mul_left 40 lower).trans cert)

theorem observed47 : upper 128 0 = 28409 := by
  exact zero_endpoint _ _ (by decide) (by decide) (by decide +kernel) (by decide +kernel)

theorem observed48 : upper 64 0 = 56010 := by
  exact zero_endpoint _ _ (by decide) (by decide) (by decide +kernel) (by decide +kernel)

/-- Specialize to the two fixed sample sizes. The endpoint calculation
    and the confidence statement are separate from the observed data. -/
theorem coverage [DecidableEq Ω] {bad' : ℕ → Ω → Bool} {q : ℝ}
    (law : TrialLaw w bad p 128) (law' : TrialLaw w bad' q 64)
    (a b : Ω → ℕ) (over : ∀ x, count bad 128 x ≤ a x)
    (over' : ∀ x, count bad' 64 x ≤ b x) :
    mass w (missedEvent (fun x => upper 128 (a x)) p ∪
      missedEvent (fun x => upper 64 (b x)) q) ≤ 1/20 :=
  simultaneous law law' a b _ _ over over'
    (fun _ => upper_certified _ _) (fun _ => upper_certified _ _)

#print axioms recurrence
#print axioms cdf_mono
#print axioms cdf_antitone
#print axioms integer_tail
#print axioms missed
#print axioms count_law
#print axioms one_sided
#print axioms simultaneous
#print axioms upper_certified
#print axioms observed47
#print axioms observed48
#print axioms coverage

end
end Cryptopals.FiniteValidation
