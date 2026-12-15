import EuclideanWorkBound
import Mathlib.Data.Nat.Prime.Basic
import Mathlib.Data.Nat.Find

/-!
Count the integers inspected from 2 onward when only coprime values
consume a unit of a quota. The predicate deciding early termination
is arbitrary. Both quota exhaustion and a zero quota are included.
-/

set_option autoImplicit false

namespace Cryptopals.CoprimePrefix

open EuclideanWorkBound

variable {p q n k j quota bits : ℕ} {accept : ℕ → Bool}

/-- After inspecting k integers, the last integer is k+1. -/
def used (n : ℕ) : ℕ → ℕ
  | 0 => 0
  | k+1 => used n k + if (k+2).Coprime n then 1 else 0

def Stop (n quota : ℕ) (accept : ℕ → Bool) (k : ℕ) : Prop :=
  quota ≤ used n k ∨ (0 < k ∧ (k+1).Coprime n ∧ accept (k+1) = true)

structure First (n quota : ℕ) (accept : ℕ → Bool) (k : ℕ) : Prop where
  stop : Stop n quota accept k
  earlier : ∀ i < k, ¬ Stop n quota accept i

theorem unique (h : First n quota accept k) (g : First n quota accept j) : k = j := by
  rcases lt_trichotomy k j with lt|eq|gt
  · exact (g.earlier k lt h.stop).elim
  · exact eq
  · exact (h.earlier j gt g.stop).elim

theorem before (h : First n quota accept k) (lt : j < k) : used n j < quota :=
  lt_of_not_ge (fun ge => h.earlier j lt (Or.inl ge))

theorem last_paid (h : First n quota accept (k+1)) :
    (k+2).Coprime n ∧ used n (k+1) = used n k + 1 := by
  have pos := before h (Nat.lt_succ_self k)
  have last : (k+2).Coprime n := by
    rcases h.stop with full|matchAt
    · by_contra miss
      simp only [used,ite_eq_right miss,Nat.add_zero] at full
      omega
    · exact matchAt.2.1
  exact ⟨last,by rw [used,ite_eq_left last]⟩

theorem used_le (h : First n quota accept k) : used n k ≤ quota := by
  cases k with
  | zero => exact Nat.zero_le _
  | succ k =>
    rw [(last_paid h).2]
    exact before h (Nat.lt_succ_self k)

/-- The larger prime cannot divide any of the inspected integers. -/
theorem one_factor (hp : p.Prime) (hq : q.Prime) (pos : 0 < j) (small : j < q) :
    j.Coprime (p*q) ↔ ¬p ∣ j := by
  rw [Nat.coprime_mul_iff_right,Nat.coprime_comm,hp.coprime_iff_not_dvd,
    Nat.coprime_comm (n := j) (m := q),hq.coprime_iff_not_dvd]
  exact and_iff_left (Nat.not_dvd_of_pos_of_lt pos small)

theorem count_exact (hp : p.Prime) (hq : q.Prime) (small : k+1 < q) :
    used (p*q) k + (k+1)/p = k := by
  induction k with
  | zero => simp [used,Nat.div_eq_of_lt hp.one_lt]
  | succ k ih =>
    have prev := ih (by omega)
    rw [used,Nat.succ_div]
    have iff := one_factor (j := k+2) hp hq (by omega) small
    by_cases div : p ∣ k+2
    · rw [ite_eq_right (fun unit => iff.mp unit div),ite_eq_left div]
      omega
    · rw [ite_eq_left (iff.mpr div),ite_eq_right div]
      omega

/-- At most one in two integers is excluded. The bound also holds when
    the smaller prime is 2. -/
theorem quota_reached (hp : p.Prime) (hq : q.Prime) (large : 2*quota+1 < q) :
    quota ≤ used (p*q) (2*quota) := by
  have exactCount := count_exact hp hq large
  have skipped := Nat.div_le_div_left (a := 2*quota+1) hp.two_le (by decide)
  omega

theorem exists_first (hp : p.Prime) (hq : q.Prime) (large : 2*quota+1 < q)
    (a : ℕ → Bool) : ∃ k, First (p*q) quota a k := by
  classical
  have hit : ∃ i, Stop (p*q) quota a i := ⟨_,Or.inl (quota_reached hp hq large)⟩
  exact ⟨Nat.find hit,Nat.find_spec hit,fun _ lt => Nat.find_min hit lt⟩

theorem inspections_le (hp : p.Prime) (hq : q.Prime) (large : 2*quota+1 < q)
    (h : First (p*q) quota accept k) : k ≤ 2*quota := by
  by_contra! lt
  exact (before h lt).not_ge (quota_reached hp hq large)

/-- The last inspection consumes quota, so the two consecutive floors
    coincide. Invert the count to obtain the exact number of skips. -/
theorem inspections_exact (hp : p.Prime) (hq : q.Prime) (large : 2*quota+1 < q)
    (h : First (p*q) quota accept k) :
    k = used (p*q) k + used (p*q) k / (p-1) := by
  have small : k+1 < q := by have := inspections_le hp hq large h; omega
  have after := count_exact hp hq small
  have prior : used (p*q) k + k/p = k := by
    cases k with
    | zero => simp [used]
    | succ k =>
      have prev := count_exact (k := k) hp hq (by omega)
      rw [(last_paid h).2]
      omega
  have same : (k+1)/p = k/p := by omega
  have lo := Nat.div_mul_le_self k p
  have hi := (Nat.div_lt_iff_lt_mul hp.pos).mp
    (show (k+1)/p < k/p+1 by omega)
  have pos : 0 < p-1 := by have := hp.two_le; omega
  have left : k/p ≤ used (p*q) k / (p-1) := by
    rw [Nat.le_div_iff_mul_le pos,Nat.mul_sub,Nat.mul_one]
    omega
  have right : used (p*q) k / (p-1) < k/p+1 := by
    rw [Nat.div_lt_iff_lt_mul pos,Nat.mul_sub,Nat.mul_one]
    rw [Nat.add_mul,Nat.one_mul] at hi ⊢
    omega
  omega

theorem no_skips (hp : p.Prime) (hq : q.Prime) (large : 2*quota+1 < q)
    (other : quota+1 < p) (h : First (p*q) quota accept k) : k = used (p*q) k := by
  have eq := inspections_exact hp hq large h
  have bound : used (p*q) k < p-1 := by have := used_le h; omega
  rw [Nat.div_eq_of_lt bound] at eq
  exact eq

theorem odd_bound (hp : p.Prime) (hq : q.Prime) (large : 2*quota+1 < q)
    (odd : 3 ≤ p) (h : First (p*q) quota accept k) :
    k ≤ used (p*q) k + used (p*q) k / 2 := by
  have split := inspections_exact hp hq large h
  have skipped := Nat.div_le_div_left (a := used (p*q) k) (b := p-1)
    (show 2 ≤ p-1 by omega) (by decide)
  omega

/-- The order on the primes is for the proof only. No factor is
    an input to the prefix counter. -/
theorem beyond (ordered : p ≤ q) (large : 2^255 ≤ p*q)
    (limit : quota ≤ 2000000) : 2*quota+1 < q := by
  by_contra! h
  have cap : q ≤ 4000001 := by omega
  have bound := Nat.mul_le_mul (ordered.trans cap) cap
  omega

/-- A gcd is charged at every position. The second fee is incurred only
    on coprime values. w prices tests, increments and the quota check. -/
def bill (w n : ℕ) (extra : ℕ → ℕ) : ℕ → ℕ
  | 0 => w
  | i+1 => bill w n extra i + cost (i+2) n + 4*w +
      if (i+2).Coprime n then extra (i+2) else 0

def inspection (w bits : ℕ) := (2*bits+3)^3 + 4*w

theorem bill_le {w cap : ℕ} {extra : ℕ → ℕ} (size : n < 2^bits)
    (last : k+1 < n) (charge : ∀ i < n, extra i ≤ cap) :
    bill w n extra k ≤ w + k*inspection w bits + used n k * cap := by
  induction k with
  | zero => simp [bill,used]
  | succ k ih =>
    have prev := ih (by omega)
    have gcd := cost_binary_bound (k+2) n bits (lt_trans last size) size
    have pay := charge (k+2) last
    rw [bill,used,Nat.succ_mul k (inspection w bits)]
    unfold inspection at *
    split
    · rw [Nat.succ_mul (used n k) cap]
      omega
    · rw [Nat.add_zero (used n k)]
      omega

/-- An exact prefix and its charge, valid for either width, any
    stop predicate and any fee function bounded on the input domain. -/
theorem priced {w cap : ℕ} {extra : ℕ → ℕ}
    (hp : p.Prime) (hq : q.Prime) (ordered : p ≤ q)
    (large : 2^255 ≤ p*q) (size : p*q < 2^bits)
    (limit : quota ≤ 2000000) (h : First (p*q) quota accept k)
    (charge : ∀ i < p*q, extra i ≤ cap) :
    let u := used (p*q) k
    u ≤ quota ∧ k = u + u/(p-1) ∧ k ≤ 2*u ∧ k+1 < p*q ∧
    bill w (p*q) extra k ≤ w + 2*u*inspection w bits + u*cap := by
  have high := beyond ordered large limit
  have equality := inspections_exact hp hq high h
  have twice : k ≤ 2 * used (p*q) k := by
    have := Nat.div_le_self (used (p*q) k) (p-1)
    omega
  have endLt : k+1 < p*q := by
    have bound := inspections_le hp hq high h
    omega
  exact ⟨used_le h,equality,twice,endLt,
    (bill_le size endLt charge).trans (Nat.add_le_add
      (Nat.add_le_add le_rfl (Nat.mul_le_mul_right _ twice)) le_rfl)⟩

#print axioms unique
#print axioms before
#print axioms last_paid
#print axioms used_le
#print axioms one_factor
#print axioms count_exact
#print axioms quota_reached
#print axioms exists_first
#print axioms inspections_le
#print axioms inspections_exact
#print axioms no_skips
#print axioms odd_bound
#print axioms beyond
#print axioms bill_le
#print axioms priced

end Cryptopals.CoprimePrefix
