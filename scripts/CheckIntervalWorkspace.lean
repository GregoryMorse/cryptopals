import CheckIntervalBudget

/-!
Numerical workspace. The codes here are independent of any concrete
allocator. They bound the live mathematical values at an interruption,
including pending recursive returns with leading zero fields.
-/

set_option autoImplicit false

namespace Cryptopals.IntervalWorkspace

open PaddingEuclidDepth47 PaddingFloorSumEuclid47
open PaddingSourceController PaddingPublicEarlyController47
open IntervalGrowth IntervalArithmetic IntervalStorage IntervalBitCost
open IntervalPrimitives IntervalVisits IntervalBudget

variable {w v d n b K c a r e : ℕ}

/-- A sentinel bit disambiguates empty and all-zero stacks. -/
def digits (w : ℕ) : List ℕ → ℕ
  | [] => 1
  | x::xs => put (digits w xs) x w

def Small (w : ℕ) (xs : List ℕ) := ∀ x ∈ xs, x < 2^w

theorem digits_pos (w : ℕ) (xs : List ℕ) : 0 < digits w xs := by
  induction xs with
  | nil => exact Nat.zero_lt_one
  | cons x xs ih =>
    rw [digits,put]
    exact (Nat.mul_pos ih (by positivity)).trans_le (Nat.le_add_right _ _)

theorem digits_bound {xs : List ℕ} (size : Small w xs) :
    digits w xs < 2^(1+xs.length*w) := by
  induction xs with
  | nil => simp [digits]
  | cons x xs ih =>
    rw [digits,List.length_cons,Nat.succ_mul,← Nat.add_assoc]
    exact put_fits (ih (fun t ht => size t (by simp [ht]))) (size x (by simp))

private theorem nonempty {x : ℕ} {xs : List ℕ} (pos : 0 < w) :
    1 < digits w (x::xs) := by
  have large := Nat.pow_le_pow_right (by decide : 0 < 2) pos
  rw [digits,put]
  have low := Nat.mul_le_mul_right (2^w) (show 1 ≤ digits w xs from digits_pos _ _)
  rw [Nat.one_mul] at low
  omega

theorem digits_inj {xs ys : List ℕ} (pos : 0 < w) (sx : Small w xs) (sy : Small w ys)
    (same : digits w xs = digits w ys) : xs = ys := by
  induction xs generalizing ys with
  | nil =>
    cases ys with
    | nil => rfl
    | cons => exact False.elim ((nonempty pos).ne same)
  | cons x xs ih =>
    cases ys with
    | nil => exact False.elim ((nonempty pos).ne same.symm)
    | cons y ys =>
      rw [digits,digits] at same
      obtain ⟨tail,head⟩ := put_inj (sx x (by simp)) (sy y (by simp)) same
      exact congrArg₂ List.cons head (ih (fun t ht => sx t (by simp [ht]))
        (fun t ht => sy t (by simp [ht])) tail)

def contribution (i m s t : ℕ) := s/m*(i*(i-1)/2) + t/m*i

/-- Only one base term is needed on return from a Euclidean child. -/
inductive Pending (c m a r : ℕ) : ℕ → ℕ → ℕ → ℕ → List ℕ → Prop
  | start : Pending c m a r c m a r []
  | next {i n s t : ℕ} {xs : List ℕ} (path : Pending c m a r i n s t xs)
      (nz : 0 < s%n) : Pending c m a r ((s%n*i + t%n)/n) (s%n) n
        ((s%n*i + t%n)%n) (contribution i n s t :: xs)

/-- Pending terms plus the remaining floor sum give exactly the root
    value. Every suspended return uses one unit of the original depth. -/
theorem suspended {m i k s t : ℕ} {xs : List ℕ} (h : Box (2^v) c m a r)
    (path : Pending c m a r i k s t xs) :
    Descendant c m a r i k s t ∧
    xs.length + depth k s = depth m a ∧ Small (reg v) xs ∧
    xs.sum + fastFloorSum i k s t = fastFloorSum c m a r := by
  induction path with
  | start =>
    exact ⟨.root,by simp,by simp [Small],by simp⟩
  | @next i n s t xs path nz ih =>
    obtain ⟨sub,steps,small,acc⟩ := ih
    have pos := (h.descendant sub).pos
    have fits : contribution i n s t < 2^reg v :=
      (operands h sub).2.2.2.2.2.2.1
    refine ⟨.tail sub nz,?_,?_,?_⟩
    · rw [depth,dite_eq_right pos.ne'] at steps
      rw [List.length_cons]
      omega
    · intro x hx
      rcases List.mem_cons.mp hx with eq | ht
      · exact eq.symm ▸ fits
      · exact small x ht
    · rw [fastFloorSum,dite_eq_right pos.ne'] at acc
      simp only [ite_eq_right nz.ne'] at acc
      rw [List.sum_cons]
      unfold contribution
      omega

/-- The nonzero divisor at the point of interruption occupies the last
    frame. Charging 2d return slots is conservative even at the leaf. -/
theorem floor_stack {m i k s t : ℕ} {xs : List ℕ}
    (h : Box (2^v) c m a r) (fits : m < 2^d)
    (path : Pending c m a r i k s t xs) :
    Small (reg v) xs ∧ digits (reg v) xs < 2^(1+2*d*reg v) ∧
    xs.sum < 2^reg v ∧ xs.length+1 ≤ 2*d := by
  obtain ⟨sub,steps,small,acc⟩ := suspended h path
  have dep := fastWithCalls_bit_bound d c m a r h.pos fits
  have live := positive_frames i k s t (h.descendant sub).pos
  rw [fastWithCalls_eq] at dep live
  change depth m a < 2*d+1 at dep
  change 1 ≤ depth k s at live
  have bound : xs.length ≤ 2*d := by omega
  have code := (digits_bound small).trans_le (Nat.pow_le_pow_right
    (by decide) (Nat.add_le_add_left (Nat.mul_le_mul_right _ bound) 1))
  have top : fastFloorSum c m a r < 2^reg v :=
    (operands h Descendant.root).2.2.2.2.2.2.2
  exact ⟨small,code,by omega,by omega⟩

/-- The caller needs only the outstanding parity bit, since base and
    modulus do not change when the exponent is halved. -/
inductive Halves (e : ℕ) : ℕ → List ℕ → Prop
  | start : Halves e e []
  | next {i : ℕ} {xs : List ℕ} (path : Halves e i xs) (pos : 0 < i) :
      Halves e (i/2) (i%2 :: xs)

def restoreExponent : List ℕ → ℕ → ℕ
  | [],k => k
  | x::xs,k => restoreExponent xs (2*k+x)

def restorePower (a n : ℕ) : List ℕ → ℕ → ℕ
  | [],z => z
  | x::xs,z =>
      let square := (z*z)%n
      restorePower a n xs (if x = 0 then square else square*(a%n)%n)

/-- Reconstruct the original exponent and the result of the recursive
    power from any intermediate point, including exponent zero. -/
theorem power_return {i : ℕ} {xs : List ℕ} (path : Halves e i xs) (a n : ℕ) :
    restoreExponent xs i = e ∧
    restorePower a n xs (ModularArithmetic.powMod a i n) = ModularArithmetic.powMod a e n := by
  induction path with
  | start => exact ⟨rfl,rfl⟩
  | @next i xs path pos ih =>
    constructor
    · rw [restoreExponent,Nat.add_comm,Nat.mod_add_div]
      exact ih.1
    · rw [restorePower]
      have prev := ih.2
      rw [ModularArithmetic.powMod,dite_eq_right pos.ne'] at prev
      exact prev

theorem halving_room {i : ℕ} {xs : List ℕ} (path : Halves e i xs) :
    i * 2^xs.length ≤ e ∧ Small 1 xs := by
  induction path with
  | start => simp [Small]
  | @next i xs path pos ih =>
    constructor
    · have h := Nat.mul_le_mul_right (2^xs.length) (show i/2*2 ≤ i by omega)
      rw [List.length_cons,pow_succ,Nat.mul_comm (2^xs.length),← Nat.mul_assoc]
      exact h.trans ih.1
    · intro x hx
      rcases List.mem_cons.mp hx with eq | ht
      · rw [eq]
        exact Nat.mod_lt _ (by decide)
      · exact ih.2 x ht

theorem power_stack {bits i : ℕ} {xs : List ℕ} (exp : e < 2^bits) (path : Halves e i xs) :
    Small 1 xs ∧ xs.length ≤ bits ∧ digits 1 xs < 2^(1+bits) := by
  have small := (halving_room path).2
  have count : xs.length ≤ bits := by
    cases path with
    | start => simp
    | @next i xs path pos =>
      have low := Nat.mul_le_mul_right (2^xs.length) (show 1 ≤ i from pos)
      rw [Nat.one_mul] at low
      have strict := low.trans_lt ((halving_room path).1.trans_lt exp)
      have less : xs.length < bits := by
        by_contra! h
        exact (not_le_of_gt strict) (Nat.pow_le_pow_right (by decide) h)
      exact less
  exact ⟨small,count,(digits_bound small).trans_le
    (Nat.pow_le_pow_right (by decide) (by omega))⟩

/-- Eight numbers of each recurrence, allowing both temporaries to be
    present simultaneously. The Euclidean list holds the four arguments,
    the triangular and affine numerators, the base and the return value.
    The second list holds the modulus, original exponent, comparison
    value, base, current exponent, residue and the two products. -/
def registers (i m s t n e x a j : ℕ) :=
  let z := ModularArithmetic.powMod a j n
  [i,m,s,t,i*(i-1),s%m*i+t%m,contribution i m s t,fastFloorSum i m s t,
    n,e,x,a,j,z,z*z,(z*z%n)*(a%n)]

theorem register_bounds {m i k s t j x : ℕ} {ys : List ℕ}
    (h : Box (2^v) c m a r) (sub : Descendant c m a r i k s t)
    (pn : 0 < n) (wide : n*n < 2^reg v) (exp : e < 2^reg v)
    (canonical : x < n) (base : Fin n) (path : Halves e j ys) :
    Small (reg v) (registers i k s t n e x base.val j) := by
  obtain ⟨i0,m0,s0,t0,tri,aff,localTerm,result⟩ := operands h sub
  have nFit : n < 2^reg v := (Nat.le_mul_of_pos_right n pn).trans_lt wide
  have xFit := canonical.trans nFit
  have aFit := base.isLt.trans nFit
  have jFit : j < 2^reg v := (Nat.le_mul_of_pos_right j (by positivity)).trans_lt
    ((halving_room path).1.trans_lt exp)
  let z := ModularArithmetic.powMod base.val j n
  have reduced : z < n := ModularArithmetic.powMod_bound _ _ _ pn
  have value := reduced.trans nFit
  have square := (Nat.mul_le_mul reduced.le reduced.le).trans_lt wide
  have product := (Nat.mul_le_mul (Nat.mod_lt (z*z) pn).le (Nat.mod_lt base.val pn).le).trans_lt wide
  intro field member
  simp only [registers,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl
  · exact i0
  · exact m0
  · exact s0
  · exact t0
  · exact tri
  · exact aff
  · exact localTerm
  · exact result
  · exact nFit
  · exact exp
  · exact xFit
  · exact aFit
  · exact jFit
  · exact value
  · exact square
  · exact product

structure Image where
  lists : Snapshot
  additions : List ℕ
  parity : List ℕ
  fields : List ℕ

structure Encodable (d v bits : ℕ) (p : Image) : Prop where
  lists : Valid d p.lists
  floor : Small (reg v) p.additions
  power : Small 1 p.parity
  words : Small (reg v) p.fields
  depth : p.additions.length ≤ 2*d
  halves : p.parity.length ≤ bits
  count : p.fields.length ≤ 16

def space (d v bits : ℕ) :=
  simultaneous d + (1+2*d*reg v) + (1+bits) + (1+16*reg v)

def imageCode (d v bits : ℕ) (p : Image) :=
  put (put (put (snapshotCode d p.lists) (digits (reg v) p.additions) (1+2*d*reg v))
    (digits 1 p.parity) (1+bits)) (digits (reg v) p.fields) (1+16*reg v)

variable {bits : ℕ}

private theorem digit_limit {xs : List ℕ} {k : ℕ} (size : Small w xs) (le : xs.length ≤ k) :
    digits w xs < 2^(1+k*w) :=
  (digits_bound size).trans_le (Nat.pow_le_pow_right (by decide)
    (Nat.add_le_add_left (Nat.mul_le_mul_right w le) 1))

theorem image_bound {p : Image} (h : Encodable d v bits p) : imageCode d v bits p < 2^space d v bits :=
  put_fits (put_fits (put_fits (snapshot_fits h.lists) (digit_limit h.floor h.depth))
    (by simpa only [Nat.mul_one] using digit_limit h.power h.halves))
    (digit_limit h.words h.count)

theorem image_inj {p q : Image} (h : Encodable d v bits p) (g : Encodable d v bits q)
    (eq : imageCode d v bits p = imageCode d v bits q) : p = q := by
  unfold imageCode at eq
  obtain ⟨upper,words⟩ := put_inj (digit_limit h.words h.count) (digit_limit g.words g.count) eq
  obtain ⟨left,parity⟩ := put_inj
    (by simpa only [Nat.mul_one] using digit_limit h.power h.halves)
    (by simpa only [Nat.mul_one] using digit_limit g.power g.halves) upper
  obtain ⟨snap,adds⟩ := put_inj (digit_limit h.floor h.depth) (digit_limit g.floor g.depth) left
  have pos : 0 < reg v := by unfold reg; omega
  have lists := snapshot_inj h.lists g.lists snap
  have addition := digits_inj pos h.floor g.floor adds
  have par := digits_inj (by decide) h.power g.power parity
  have fields := digits_inj pos h.words g.words words
  cases p
  cases q
  simp only at lists addition par fields
  rw [lists,addition,par,fields]

/-- Joint coding for every valid refinement snapshot and any two
    suspended arithmetic operations at the stated widths. -/
theorem live_image {p : Snapshot} (lists : Valid d p)
    {m i k s t j x : ℕ} {xs ys : List ℕ}
    (h : Box (2^v) c m a r) (fits : m < 2^d)
    (floor : Pending c m a r i k s t xs)
    (pn : 0 < n) (wide : n*n < 2^reg v) (exp : e < 2^bits) (room : bits ≤ reg v)
    (canonical : x < n) (base : Fin n) (power : Halves e j ys) :
    Encodable d v bits ⟨p,xs,ys,registers i k s t n e x base.val j⟩ := by
  obtain ⟨sx,_,_,len⟩ := floor_stack h fits floor
  obtain ⟨sy,lim,_⟩ := power_stack exp power
  have actual := (suspended h floor).1
  have eFit := exp.trans_le (Nat.pow_le_pow_right (by decide) room)
  exact ⟨lists,sx,sy,register_bounds h actual pn wide eFit canonical base power,
    Nat.le_of_succ_le len,lim,le_rfl⟩

theorem space256 : space 242 263 256 = 754463 := by decide +kernel
theorem space768 : space 754 775 768 = 4664607 := by decide +kernel

#print axioms digits_pos
#print axioms digits_bound
#print axioms digits_inj
#print axioms suspended
#print axioms floor_stack
#print axioms power_return
#print axioms halving_room
#print axioms power_stack
#print axioms register_bounds
#print axioms image_bound
#print axioms image_inj
#print axioms live_image
#print axioms space256
#print axioms space768

end Cryptopals.IntervalWorkspace
