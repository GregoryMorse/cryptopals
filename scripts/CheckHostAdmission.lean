import Mathlib.Data.Nat.Size
import Mathlib.Tactic.Ring

/-! Numeric entry conditions for the two manual routes.
    The shift loop runs after the library width calculation in each host.
    Keep the checked cast, raw input guards and resource profile distinct. -/

set_option autoImplicit false

namespace Cryptopals.HostAdmission

variable {n u k i bits len : ℕ}

theorem shift_size (positive : 0 < u) : (u >>> 1).size + 1 = u.size := by
  rw [Nat.shiftRight_eq_div_pow, pow_one]
  have low := Nat.lt_size_self (u/2)
  have upper : u.size ≤ (u/2).size + 1 := by
    apply Nat.size_le.mpr
    rw [pow_succ]
    omega
  have high := Nat.lt_size_self u
  have pos := Nat.size_pos.mpr positive
  have lower : (u/2).size ≤ u.size - 1 := by
    apply Nat.size_le.mpr
    rw [show 2^u.size = 2^(u.size-1)*2 by rw [← pow_succ, Nat.sub_add_cancel pos]] at high
    omega
  omega

/-- All visits to the guard, including the final test with zero value. -/
inductive Visit (n : ℕ) : ℕ → ℕ → Prop
  | start : Visit n 0 n
  | more {i u : ℕ} (here : Visit n i u) (active : 0 < u) : Visit n (i+1) (u >>> 1)

theorem invariant (here : Visit n i u) :
    i + u.size = n.size ∧ u = n >>> i := by
  induction here with
  | start => simp
  | more _ active ih =>
    have step := shift_size active
    exact ⟨by omega, by rw [ih.2, Nat.shiftRight_add]⟩

theorem reached (within : i ≤ n.size) : Visit n i (n >>> i) := by
  induction i with
  | zero => simpa using Visit.start (n := n)
  | succ i ih =>
    have earlier := ih (by omega)
    have eq := (invariant earlier).1
    have active : 0 < n >>> i := Nat.size_pos.mp (by omega)
    simpa only [Nat.shiftRight_add] using Visit.more earlier active

theorem final_visit : Visit n i 0 ↔ i = n.size := by
  constructor
  · intro done
    simpa using (invariant done).1
  · rintro rfl
    have last := reached (le_refl n.size)
    have eq := (invariant last).1
    rwa [Nat.size_eq_zero.mp (show (n >>> n.size).size = 0 by omega)] at last

theorem manual_count (here : Visit n i u) :
    (u = 0 ↔ i = n.size) ∧ (0 < u → i+1 ≤ n.size) := by
  have eq := (invariant here).1
  have zero := Nat.size_eq_zero (n := u)
  omega

def signed (k : ℕ) := (BitVec.ofNat 32 k).toInt

theorem cast_exact (small : k < 2^31) : signed k = (k : ℤ) := by
  unfold signed
  rw [BitVec.toInt_eq_toNat_cond,BitVec.toNat_ofNat,Nat.mod_eq_of_lt (by omega)]
  exact ite_eq_left (by omega)

theorem checked_loop (room : n.size + 7 < 2^31) (here : Visit n i u) :
    signed i = (i : ℤ) ∧ (0 < u → signed (i+1) = (i : ℤ)+1) ∧
    signed (i+7) = (i : ℤ)+7 ∧ signed (n.size+7) = (n.size : ℤ)+7 := by
  have eq := (invariant here).1
  refine ⟨cast_exact (by omega), fun _ => ?_, ?_, ?_⟩
  all_goals rw [cast_exact (by omega)]; omega

/-- Both reference computations use the bit length of a positive integer.
    The manual override takes its counter from the last guard visit. -/
inductive Count (n : ℕ) : Bool → ℕ → Prop
  | reference : Count n false n.size
  | manual {i : ℕ} (stop : Visit n i 0) : Count n true i

theorem count_exact (manual : Bool) : Count n manual i ↔ i = n.size := by
  constructor
  · intro reason
    cases reason with
    | reference => rfl
    | manual done => exact final_visit.mp done
  · rintro rfl
    cases manual
    · exact .reference
    · exact .manual (final_visit.mpr rfl)

/-- C#'s first addition takes place before the checked narrowing.
    Its numerator is nonnegative, so truncation agrees with floor. -/
theorem division (room : k + 7 < 2^31) :
    (signed (k+7)).tdiv 8 = (((k+7)/8 : ℕ) : ℤ) := by
  rw [cast_exact room]
  rfl

theorem length_guard : 11 ≤ (n.size+7)/8 ↔ 256^10 ≤ n := by
  have limit := Nat.lt_size (m := 80) (n := n)
  change 11 ≤ (n.size+7)/8 ↔ 2^80 ≤ n
  omega

def scale (len : ℕ) := (1 : ℕ) <<< (8*(len-2))

theorem shift_exact (len : ℕ) : scale len = 2^(8*(len-2)) := by
  simp [scale,Nat.shiftLeft_eq]

theorem signed_shift (room : n.size + 7 < 2^31) (width : len = (n.size+7)/8)
    (valid : 11 ≤ len) :
    signed len = (len : ℤ) ∧ signed (len-2) = (len : ℤ)-2 ∧
    signed (8*(len-2)) = 8*((len : ℤ)-2) := by
  refine ⟨cast_exact (by omega), ?_, ?_⟩
  all_goals rw [cast_exact (by omega)]; omega

/-- Capture the guards of a normal run (diagnostic trace absent).
    The signed arguments permit testing negative inputs before conversion.
    The upper resource limit is deliberately absent from the source guards. -/
def Entry (manual checked : Bool) (n : ℕ) (x quota : ℤ) (len b : ℕ) : Prop :=
  0 < x ∧ x < n ∧ 1 ≤ quota ∧
  (checked = true → n.size+7 < 2^31) ∧
  ∃ k, Count n manual k ∧ len = (k+7)/8 ∧ 11 ≤ len ∧ b = scale len

theorem entry_iff (manual checked : Bool) (x quota : ℤ) (b : ℕ) :
    Entry manual checked n x quota len b ↔
      0 < x ∧ x < n ∧ 1 ≤ quota ∧ (checked = true → n.size+7 < 2^31) ∧
      256^10 ≤ n ∧ len = (n.size+7)/8 ∧ b = 2^(8*(len-2)) := by
  constructor
  · rintro ⟨pos,upper,q,room,k,count,width,ok,eq⟩
    rw [(count_exact _).mp count] at width
    exact ⟨pos,upper,q,room,length_guard.mp (by omega),width,eq.trans (shift_exact _)⟩
  · rintro ⟨pos,upper,q,room,enough,width,eq⟩
    exact ⟨pos,upper,q,room,n.size,(count_exact _).mpr rfl,width,
      by rw [width]; exact length_guard.mpr enough,eq.trans (shift_exact _).symm⟩

theorem agreement (manual other : Bool) (x quota : ℤ) (b : ℕ)
    (room : n.size+7 < 2^31) :
    Entry manual false n x quota len b ↔ Entry other true n x quota len b := by
  simp only [entry_iff,room,implies_true, true_and]

theorem outside_budget (manual checked : Bool) (size : n.size = 256) :
    Entry manual checked n 1 2000001 32 (2^240) := by
  have low := Nat.lt_size.mp (show 1 < n.size by omega)
  rw [entry_iff]
  refine ⟨by decide,by omega,by decide,fun _ => by omega,length_guard.mp (by omega),
    by omega,rfl⟩

theorem profile (manual checked : Bool) {x quota : ℕ} (size : n.size = bits)
    (width : bits = 8*len) (large : 11 ≤ len) (room : bits + 7 < 2^31)
    (pos : 0 < x) (lt : x < n) (q : 0 < quota) (cap : quota ≤ 2000000) :
    Entry manual checked n x quota len (2^(8*(len-2))) ∧
    signed quota = (quota : ℤ) ∧
    (signed (n.size+7)).tdiv 8 = (len : ℤ) ∧
    signed (8*(len-2)) = 8*((len : ℤ)-2) ∧
    ∀ i u, Visit n i u → signed i = (i : ℤ) ∧ (0 < u → signed (i+1) = (i : ℤ)+1) := by
  have eq : len = (n.size+7)/8 := by omega
  have bound : n.size+7 < 2^31 := by omega
  rw [entry_iff, division bound, ← eq]
  refine ⟨⟨by omega,by omega,by omega,fun _ => bound,length_guard.mp (by omega),rfl,rfl⟩,
    cast_exact (by omega),rfl,(signed_shift bound eq large).2.2,?_⟩
  intro i u here
  exact ⟨(checked_loop bound here).1,(checked_loop bound here).2.1⟩

#print axioms shift_size
#print axioms invariant
#print axioms reached
#print axioms final_visit
#print axioms manual_count
#print axioms cast_exact
#print axioms checked_loop
#print axioms count_exact
#print axioms division
#print axioms length_guard
#print axioms shift_exact
#print axioms signed_shift
#print axioms entry_iff
#print axioms agreement
#print axioms outside_budget
#print axioms profile

end Cryptopals.HostAdmission
