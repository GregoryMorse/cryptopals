import CheckLiveBank

/-! Caller-owned integers at entry, around an external call, and on
    either return path. The external function itself is a parameter. -/

set_option autoImplicit false

namespace Cryptopals.LiveBoundary

open LiveBank CoprimePrefix IntegerBoundary ModularArithmetic
open PaddingFactorRecovery48 IntervalBudget

variable {p q n b d v bits len x e y a quota fuel u t k : ℕ}

def environment (n b d bits len e x a y quota u fuel : ℕ) : List ℤ :=
  [n,b,d,bits,len,e,x,a,y,quota,u,fuel,↑(quota-u),↑(fuel+u),↑(2*b),↑(3*b),↑(3*b-1),↑(8*b)]

theorem environment_row (h : Size n b d v bits len)
    (exp : e < 2^bits) (input : x < n) (arg : a < n) (comparison : y < n)
    (cap : quota ≤ 2000000) (remaining : u+fuel ≤ quota) :
    Row v (environment n b d bits len e x a y quota u fuel) := by
  have room := h.head
  have index := h.cursors
  have bytes := h.bytes
  have pow : 2^bits ≤ limit v := Nat.pow_le_pow_right (by decide) h.contain
  have width := Nat.lt_two_pow_self (n := bits)
  refine ⟨by simp [environment],?_⟩
  intro z hz
  simp only [environment,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> omega

/-- t is the number of completed inspections. Include the cursor just
    after the last inspection, where no further call may be made. -/
def entry (n quota t : ℕ) : List ℤ :=
  [quota,t,↑(t+1),↑(t+2),↑(Nat.gcd (t+2) n),↑(used n t),↑(quota-used n t)]

theorem entry_row (h : Size (p*q) b d v bits len) (hp : p.Prime) (hq : q.Prime)
    (ordered : p ≤ q) {accept : ℕ → Bool} (cap : quota ≤ 2000000)
    (first : First (p*q) quota accept k) (time : t ≤ k) :
    used (p*q) t ≤ quota ∧ t+2 < p*q ∧ Row v (entry (p*q) quota t) := by
  have high := beyond ordered h.base cap
  have count := inspections_le hp hq high first
  have room := h.head
  have big := h.base
  have calls : used (p*q) t ≤ quota := by
    rcases time.eq_or_lt with rfl|earlier
    · exact used_le first
    · exact (before first earlier).le
  have gcd := Nat.le_of_dvd (show 0 < t+2 by omega) (Nat.gcd_dvd_left (t+2) (p*q))
  refine ⟨calls,by omega,⟨by simp [entry],?_⟩⟩
  intro z hz
  simp only [entry,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> omega

def call (n e x : ℕ) (s : ℤ) (answer : Bool) : List ℤ :=
  let base := (s % (n:ℤ)).toNat
  let z := powMod base e n
  [s,base,z,↑(x*z),↑(x*z%n),if answer then 1 else 0]

theorem call_row (h : Size n b d v bits len) (input : x < n)
    {s : ℤ} (field : s.natAbs < limit v) (e : ℕ) (answer : Bool) :
    (s % (n:ℤ)).toNat < n ∧ Row v (call n e x s answer) := by
  have pos := h.head.1
  have small := h.head.2.1
  have mod := Int.emod_lt_of_pos s (show 0 < (n:ℤ) by omega)
  have reduced : (s % (n:ℤ)).toNat < n := by omega
  have value := powMod_bound (s % (n:ℤ)).toNat e n pos
  have product := (Nat.mul_le_mul input.le value.le).trans_lt h.products
  have residue := Nat.mod_lt (x * powMod (s % (n:ℤ)).toNat e n) pos
  refine ⟨reduced,⟨by simp [call],?_⟩⟩
  intro z hz
  simp only [call,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl
  · exact field
  · exact reduced.trans small
  · exact value.trans small
  · exact product
  · exact residue.trans small
  · split <;> omega

/-- The nonpositive and improper-divisor exits need only the guard.
    No modular inversion is used to classify those exits. -/
def guardRow (n x : ℕ) : List ℤ :=
  let g := factorFromResidue x n
  [n,x,g,↑(n/g),↑(n%g)]

theorem guard_row (h : Size n b d v bits len) (input : x < n) :
    Row v (guardRow n x) := by
  have small := h.head.2.1
  have le : factorFromResidue x n ≤ n := Nat.le_of_dvd h.head.1 (Nat.gcd_dvd_right _ _)
  have div := Nat.div_le_self n (factorFromResidue x n)
  have rem := Nat.mod_le n (factorFromResidue x n)
  refine ⟨by simp [guardRow],?_⟩
  intro z hz
  simp only [guardRow,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl
  · exact small
  · exact input.trans small
  · exact le.trans_lt small
  · exact div.trans_lt small
  · exact rem.trans_lt small

def alternateRow (n e x : ℕ) : List ℤ :=
  let g := factorFromResidue x n
  let m := periodFromFactor n g
  let z := recoverFromFactor x e n
  [g,↑(g-1),↑(n/g),↑(n/g-1),m,RSA.inverse e m,z,↑(powMod z e n)]

theorem alternate_row (h : Size n b d v bits len) (input : x < n)
    (positive : 0 < x) (proper : 1 < factorFromResidue x n) (e : ℕ) :
    0 < periodFromFactor n (factorFromResidue x n) ∧
    periodFromFactor n (factorFromResidue x n) < 2^bits ∧ Row v (alternateRow n e x) := by
  have small := h.head.2.1
  have less : factorFromResidue x n < n :=
    (Nat.le_of_dvd positive (Nat.gcd_dvd_left x n)).trans_lt input
  have div := Nat.div_le_self n (factorFromResidue x n)
  obtain ⟨pos,le⟩ := period_bounds (Nat.gcd_dvd_right x n) less proper
  change 0 < periodFromFactor n (factorFromResidue x n) at pos
  change periodFromFactor n (factorFromResidue x n) ≤ n at le
  have inv := RSA.inverse_bounds e _ pos
  have y : recoverFromFactor x e n < n := powMod_bound _ _ _ h.head.1
  have final := powMod_bound (recoverFromFactor x e n) e n h.head.1
  refine ⟨pos,le.trans_lt h.high,⟨by simp [alternateRow],?_⟩⟩
  intro z hz
  simp only [alternateRow,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl
  · exact less.trans small
  · exact (Nat.sub_le _ _).trans_lt (less.trans small)
  · exact div.trans_lt small
  · exact (Nat.sub_le _ _).trans_lt (div.trans_lt small)
  · exact le.trans_lt small
  · omega
  · exact y.trans small
  · exact final.trans small

def output (n e a z : ℕ) : List ℤ :=
  let inv := RSA.inverse a n
  let product := z * inv.toNat
  [z,a,inv,product,↑(product%n),↑(powMod (product%n) e n)]

theorem output_row (h : Size n b d v bits len) (arg : a < n)
    (value : y < n) (e : ℕ) : Row v (output n e a y) := by
  have pos := h.head.1
  have small := h.head.2.1
  have inv := RSA.inverse_bounds a n pos
  have less : (RSA.inverse a n).toNat < n := by omega
  have product := (Nat.mul_le_mul value.le less.le).trans_lt h.products
  have reduced := Nat.mod_lt (y*(RSA.inverse a n).toNat) pos
  have final := powMod_bound (y*(RSA.inverse a n).toNat%n) e n pos
  refine ⟨by simp [output],?_⟩
  intro z hz
  simp only [output,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl <;> omega

/-- Conversion registers include the partial accumulator, shifted value
    and next byte, even though these can share storage in a loop. -/
def transfer (len left value current acc byte : ℕ) : List ℤ :=
  [len,left,value,current,↑(current/256),↑(current%256),acc,↑(256*acc),byte,↑(256*acc+byte)]

theorem transfer_row (h : Size n b d v bits len) {left acc byte : ℕ}
    (value : x < 256^len) (current : y < 256^left) (count : left ≤ len)
    (data : acc < 256^k) (digit : byte < 256) (step : k < len) :
    Row v (transfer len left x y acc byte) := by
  have bound : 256^len ≤ limit v := by
    rw [radix,← h.bytes]
    exact Nat.pow_le_pow_right (by decide) h.contain
  have small := (Nat.pow_le_pow_right (by decide : 0 < 256) count).trans bound
  have next := (Nat.pow_le_pow_right (by decide : 0 < 256) step).trans bound
  rw [pow_succ] at next
  have power := Nat.lt_two_pow_self (n := bits)
  have size := h.bytes
  have original := value.trans_le bound
  rw [radix,← size] at bound
  have div := Nat.div_le_self y 256
  have rem := Nat.mod_lt y (by decide : 0 < 256)
  refine ⟨by simp [transfer],?_⟩
  intro z hz
  simp only [transfer,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> omega

#print axioms environment_row
#print axioms entry_row
#print axioms call_row
#print axioms guard_row
#print axioms alternate_row
#print axioms output_row
#print axioms transfer_row

end Cryptopals.LiveBoundary
