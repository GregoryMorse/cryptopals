import CheckIntegerBoundary
import CheckCoprimePrefix

/-!
Shared budget for arithmetic at the two ends of the interval calculation.
Only calls to the external Boolean function are counted. The cost of the
function itself is outside this arithmetic model.
-/

set_option autoImplicit false

namespace Cryptopals.IntegerBudget

open IntegerBoundary CoprimePrefix IntervalBudget IntervalPrimitives
open PaddingSourceController PaddingPublicEarlyController47
open PaddingOracleSourceTrace PaddingFactorRecovery48

variable {p q n x e w len bits d v b quota u billIn fuel : ℕ}

def quotaMax := 2000000

/-- Direct entry consumes at most one call. In a filtered prefix each
    gcd is priced, even when that inspection consumes no call. -/
inductive Entry (n e w quota : ℕ) : ℕ → ℕ → Prop
  | direct (calls : ℕ) (one : calls ≤ 1) (within : calls ≤ quota) :
      Entry n e w quota calls (w + calls * scaledPower w e)
  | filtered {accept : ℕ → Bool} {k : ℕ} (h : First n quota accept k) :
      Entry n e w quota (used n k) (bill w n (fun _ => scaledPower w e) k)

def prefixCap (w bits : ℕ) := w + 2*quotaMax*inspection w bits

/-- The accounting separates gcd costs from arithmetic per call.
    This permits the later phase to use exactly the unspent quota. -/
theorem entry_le (hp : p.Prime) (hq : q.Prime) (ordered : p ≤ q)
    (large : 2^255 ≤ p*q) (size : p*q < 2^bits) (wide : p*q*(p*q) < 2^w)
    (exp : e < 2^bits) (limit : quota ≤ quotaMax)
    (entry : Entry (p*q) e w quota u billIn) :
    u ≤ quota ∧ billIn ≤ prefixCap w bits + u*scaledCap w bits := by
  have pos : 0 < p*q := Nat.mul_pos hp.pos hq.pos
  have scaled := (scaled_le pos wide exp (x := 0) pos 0).1
  cases entry with
  | direct calls _ within =>
    exact ⟨within,Nat.add_le_add (Nat.le_add_right _ _) (Nat.mul_le_mul_left _ scaled)⟩
  | @filtered accept k h =>
    obtain ⟨bound,_,_,_,price⟩ := priced (w := w) (extra := fun _ => scaledPower w e)
      hp hq ordered large size limit h (fun _ _ => scaled)
    have count := Nat.mul_le_mul_left 2 (bound.trans limit)
    exact ⟨bound,price.trans (Nat.add_le_add
      (Nat.add_le_add le_rfl (Nat.mul_le_mul_right _ count)) le_rfl)⟩

/-- The extra slot allows recomputing the accepted value once. It
    does not increase the count of calls. -/
def scaledTotal (w bits : ℕ) :=
  prefixCap w bits + (quotaMax+1)*scaledCap w bits

theorem shared_cap {r : ℕ} (expensive : scaledPower w e ≤ scaledCap w bits)
    (init : billIn ≤ prefixCap w bits + u*scaledCap w bits) (usedLimit : u+r ≤ quotaMax) :
    billIn + (r+1)*scaledPower w e ≤ scaledTotal w bits := by
  have head := Nat.add_le_add init (Nat.mul_le_mul_left (r+1) expensive)
  rw [Nat.add_assoc,← Nat.add_mul,← Nat.add_assoc] at head
  exact head.trans (Nat.add_le_add le_rfl (Nat.mul_le_mul_right _ (Nat.succ_le_succ usedLimit)))

/-- The gcd is paid before the branch decision. Reserve a fixed slot
    for range checks, initial size arithmetic and terminal tests. -/
def initialCharge (w x n : ℕ) := EuclideanWorkBound.cost x n + fee w 12 2 2
def initialCap (w bits : ℕ) := (2*bits+3)^3 + fee w 12 2 2

def mainCap (d v bits len : ℕ) :=
  let w := reg v+1
  scaledTotal w bits + allowance d v bits quotaMax + finishCap w bits len

def total (d v bits len : ℕ) :=
  let w := reg v+1
  initialCap w bits + max (alternateCap w bits len) (mainCap d v bits len)

def exitCharge (method : Method) (w n e a len billIn : ℕ) (r : EarlyReport) :=
  billIn + (r.calls+1)*scaledPower w e + finish method w n e a len r.answer

/-- Same call count, exponent, result and final branch as the interval
    theorem. The invoice can use any admitted interval charge up to its
    proved allowance. Both the actual entry and exit are charged. -/
def Covered (method : Method) (f : ℤ → Bool)
    (n e x a y b d v bits len quota u billIn fuel : ℕ) : Prop :=
  let r := runPublic f n e y b (initialState b u) fuel
  let w := reg v+1
  Costed f n e y b u fuel d v bits ∧ u+r.calls ≤ quota ∧
  ∀ work ≤ allowance d v bits fuel,
    initialCharge w x n + (work + exitCharge method w n e a len billIn r) ≤ total d v bits len

theorem combine {a y : ℕ} {f : ℤ → Bool} (method : Method)
    (large : 0 < n) (size : n < 2^bits) (wide : n*n < 2^(reg v+1))
    (exp : e < 2^bits) (canonical : x < n) (arg : a < n)
    (init : billIn ≤ prefixCap (reg v+1) bits + u*scaledCap (reg v+1) bits)
    (limit : quota ≤ quotaMax) (remaining : u+fuel ≤ quota)
    (proof : Costed f n e y b u fuel d v bits) :
    Covered method f n e x a y b d v bits len quota u billIn fuel := by
  let w := reg v+1
  let r := runPublic f n e y b (initialState b u) fuel
  have calls : r.calls ≤ fuel := proof.1
  have within : u+r.calls ≤ quota := (Nat.add_le_add le_rfl calls).trans remaining
  have beginCost : initialCharge w x n ≤ initialCap w bits :=
    Nat.add_le_add (EuclideanWorkBound.cost_binary_bound x n bits (canonical.trans size) size) le_rfl
  have scaled := (scaled_le large wide exp canonical 0).1
  have joint := shared_cap scaled init (within.trans limit)
  have last := IntegerBoundary.finish_le method large size wide exp (arg.trans size) len r.answer
  have phases := allowance_mono d v bits
    (show fuel ≤ quotaMax by omega)
  refine ⟨proof,within,fun work charge => Nat.add_le_add beginCost (le_max_of_le_right ?_)⟩
  change work + (billIn + (r.calls+1)*scaledPower w e + finish method w n e a len r.answer) ≤
    scaledTotal w bits + allowance d v bits quotaMax + finishCap w bits len
  rw [← Nat.add_assoc,Nat.add_comm work]
  exact Nat.add_le_add (Nat.add_le_add joint (charge.trans phases)) last

/-- Every arithmetic case, including a failed entry and no result
    after a successful entry. The elementary divisibility count places
    no restriction on the Boolean predicate. The later comparison value
    and the correction argument may be any canonical residues. -/
def AllCases (n e x b d v bits len quota cap : ℕ) : Prop :=
  let w := reg v+1
  total d v bits len = cap ∧
  initialCharge w x n ≤ cap ∧
  (∀ accept, ∃! k, First n quota accept k) ∧
  (∀ method, 0 < x → 1 < factorFromResidue x n →
    initialCharge w x n + alternate method w n e x len ≤ cap ∧
    recoverFromFactor x e n < n ∧
    SRP.decodeInteger (RSAEntry.fixedBytes len (recoverFromFactor x e n)) =
      recoverFromFactor x e n) ∧
  (∀ calls charge, Entry n e w quota calls charge →
    calls ≤ quota ∧ initialCharge w x n + charge ≤ cap ∧
    ∀ method f a y remaining, a < n → y < n → calls+remaining ≤ quota →
      Covered method f n e x a y b d v bits len quota calls charge remaining)

theorem all_cases {cap : ℕ}
    (factors : ∃ p q : ℕ, p.Prime ∧ q.Prime ∧ p ≤ q ∧ n = p*q)
    (large : 2^255 ≤ n) (size : n < 2^bits) (wide : n*n < 2^(reg v+1))
    (exp : e < 2^bits) (canonical : x < n) (capacity : n < 256^len)
    (limit : quota ≤ quotaMax) (amount : total d v bits len = cap)
    (phase : ∀ (f : ℤ → Bool) y calls fuel, y < n → calls+fuel ≤ quotaMax →
      Costed f n e y b calls fuel d v bits) :
    AllCases n e x b d v bits len quota cap := by
  obtain ⟨p,q,hp,hq,ordered,rfl⟩ := factors
  subst cap
  let w := reg v+1
  have start : initialCharge w x (p*q) ≤ initialCap w bits :=
    Nat.add_le_add (EuclideanWorkBound.cost_binary_bound _ _ _ (canonical.trans size) size) le_rfl
  have pos := Nat.mul_pos hp.pos hq.pos
  refine ⟨rfl,start.trans (Nat.le_add_right _ _),?_,?_,?_⟩
  · intro accept
    obtain ⟨k,first⟩ := exists_first hp hq (beyond ordered large limit) accept
    exact ⟨k,first,fun i other => unique other first⟩
  · intro method positive nonunit
    obtain ⟨price,range,bytes⟩ := alternate_le method positive canonical nonunit size wide exp capacity
    exact ⟨Nat.add_le_add start (le_max_of_le_left price),range,bytes⟩
  · intro calls charge entry
    obtain ⟨within,cost⟩ := entry_le hp hq ordered large size wide exp limit entry
    refine ⟨within,Nat.add_le_add start (le_max_of_le_right ?_),?_⟩
    · have less : calls ≤ quotaMax+1 := Nat.le_succ_of_le (within.trans limit)
      have bound : charge ≤ scaledTotal w bits :=
        cost.trans (Nat.add_le_add le_rfl (Nat.mul_le_mul_right _ less))
      exact (bound.trans (Nat.le_add_right _ _)).trans (Nat.le_add_right _ _)
    · intro method f a y remaining arg inside slack
      exact combine method pos size wide exp canonical arg cost limit slack
        (phase f y calls remaining inside (slack.trans limit))

theorem factor_order (hp : p.Prime) (hq : q.Prime) :
    ∃ r s : ℕ, r.Prime ∧ s.Prime ∧ r ≤ s ∧ p*q = r*s := by
  rcases le_total p q with l|r
  · exact ⟨p,q,hp,hq,l,rfl⟩
  · exact ⟨q,p,hq,hp,r,Nat.mul_comm _ _⟩

theorem width256 (hp : p.Prime) (hq : q.Prime)
    (size : 2^255 ≤ p*q ∧ p*q < 2^256) (exp : e < 2^256) (canonical : x < p*q)
    (limit : quota ≤ 2000000) :
    AllCases (p*q) e x (2^240) 242 263 256 32 quota 11154529134748856707 := by
  exact all_cases (factor_order hp hq) size.1 size.2 (power_room size.2 (by decide)) exp
    canonical (by rw [radix]; exact size.2) limit (by decide +kernel)
    (fun f y calls fuel inside cap =>
      (certified256 f _ _ _ size exp inside calls fuel cap).1)

set_option exponentiation.threshold 800 in
theorem width768 (hp : p.Prime) (hq : q.Prime)
    (size : 2^767 ≤ p*q ∧ p*q < 2^768) (exp : e < 2^768) (canonical : x < p*q)
    (limit : quota ≤ 2000000) :
    AllCases (p*q) e x (2^752) 754 775 768 96 quota 936200794564379502723 := by
  have lower := Nat.pow_le_pow_right (by decide : 0 < 2) (by decide : 255 ≤ 767)
  exact all_cases (factor_order hp hq) (lower.trans size.1)
    size.2 (power_room size.2 (by decide)) exp canonical (by rw [radix]; exact size.2)
    limit (by decide +kernel)
    (fun f y calls fuel inside cap =>
      (certified768 f _ _ _ size exp inside calls fuel cap).1)

#print axioms entry_le
#print axioms shared_cap
#print axioms combine
#print axioms all_cases
#print axioms factor_order
#print axioms width256
#print axioms width768

end Cryptopals.IntegerBudget
