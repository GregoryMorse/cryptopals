import CheckIntervalArithmetic

/-!
A fixed-width representation theorem for the abstract interval state.
All retained states use the same code, including at the empty-list and
exhausted exits. The storage measure is the number of bits of a lossless
representation. It does not measure a host language's physical heap.
-/

set_option autoImplicit false

namespace Cryptopals.IntervalStorage

open PaddingIntervals PaddingOracleSourceTrace PaddingSourceController
open PaddingOracleHostRefine PaddingOracleHostMerge PaddingRefinementWork47
open PaddingPublicEarlyController47 IntervalGrowth IntervalArithmetic

/-- Append a field of a known width, most significant field first. -/
def put (x v w : ℕ) := x*2^w+v

theorem put_fits {x v k w : ℕ} (a : x < 2^k) (b : v < 2^w) :
    put x v w < 2^(k+w) := by
  rw [pow_add]
  have next := Nat.mul_le_mul_right (2^w) (show x+1 ≤ 2^k from a)
  rw [Nat.succ_mul] at next
  unfold put
  omega

private theorem put_lt {x y v z w : ℕ} (lt : x < y) (fits : v < 2^w) :
    put x v w < put y z w := by
  have next := Nat.mul_le_mul_right (2^w) (show x+1 ≤ y from lt)
  rw [Nat.succ_mul] at next
  unfold put
  omega

theorem put_inj {x y v z w : ℕ} (l : v < 2^w) (r : z < 2^w)
    (same : put x v w = put y z w) : x = y ∧ v = z := by
  rcases lt_trichotomy x y with left | eq | right
  · exact False.elim ((put_lt left l).ne same)
  · subst y
    unfold put at same
    exact ⟨rfl,by omega⟩
  · exact False.elim ((put_lt right r).ne same.symm)

/-- The upper coordinate is strictly positive in every row, so no
    leading or trailing sentinel and no separate length field are needed. -/
def Digits (w : ℕ) (xs : List Interval) : Prop :=
  ∀ i ∈ xs, 0 < i.1 ∧ i.1 ≤ i.2 ∧ i.2 < (2:ℕ)^w

def packed (w : ℕ) : List Interval → ℕ
  | [] => 0
  | i::xs => put (put (packed w xs) i.1.toNat w) i.2.toNat w

variable {w : ℕ} {xs ys : List Interval}

theorem packed_fits (h : Digits w xs) : packed w xs < 2^(xs.length*2*w) := by
  induction xs with
  | nil => simp [packed]
  | cons p xs ih =>
    obtain ⟨lo,ord,high⟩ := h p (by simp)
    have rest := ih (fun i hi => h i (by simp [hi]))
    rw [List.length_cons,show (xs.length+1)*2*w = xs.length*2*w+w+w by ring,packed]
    exact put_fits (put_fits rest (by omega)) (by omega)

private theorem nonzero {p : Interval} (h : Digits w (p::xs)) : packed w (p::xs) ≠ 0 := by
  obtain ⟨_,_,_⟩ := h p (by simp)
  simp only [packed,put]
  omega

theorem packed_inj (h : Digits w xs) (g : Digits w ys)
    (same : packed w xs = packed w ys) : xs = ys := by
  induction xs generalizing ys with
  | nil =>
    cases ys with
    | nil => rfl
    | cons => exact False.elim (nonzero g same.symm)
  | cons p xs ih =>
    cases ys with
    | nil => exact False.elim (nonzero h same)
    | cons q ys =>
      obtain ⟨_,_,_⟩ := h p (by simp)
      obtain ⟨_,_,_⟩ := g q (by simp)
      rw [packed,packed] at same
      obtain ⟨left,upper⟩ := put_inj (by omega) (by omega) same
      obtain ⟨tail,lower⟩ := put_inj (by omega) (by omega) left
      have head : p = q := Prod.ext (by omega) (by omega)
      exact congrArg₂ List.cons head (ih (fun i hi => h i (by simp [hi]))
        (fun i hi => g i (by simp [hi])) tail)

/-- Zero codes absence. A positive previous value fits in one more
    bit than an endpoint. -/
def prior : Option ℤ → ℕ
  | none => 0
  | some s => s.toNat

def PriorFits (w : ℕ) (p : Option ℤ) := ∀ s, p = some s → 0 < s ∧ s < (2:ℕ)^(w+1)

theorem prior_fits {p : Option ℤ} (h : PriorFits w p) : prior p < 2^(w+1) := by
  cases p with
  | none => exact pow_pos (by decide) _
  | some s => have := h s rfl; rw [prior]; omega

theorem prior_inj {p q : Option ℤ} (h : PriorFits w p) (g : PriorFits w q)
    (same : prior p = prior q) : p = q := by
  cases p <;> cases q <;> simp [prior,PriorFits] at * <;> omega

/-- 185 pairs of w-bit endpoints, a w+1 bit previous value, a 21-bit
    count, and an 8-bit peak count. -/
structure Fits (w : ℕ) (st : State) : Prop where
  endpoints : Digits w st.intervals
  size : st.intervals.length ≤ 185
  prev : PriorFits w st.previous
  count : st.queries ≤ 2000000
  peak : st.maximum ≤ 185

def width (w : ℕ) := 371*w+30

def encode (w : ℕ) (st : State) :=
  put (put (put (packed w st.intervals) (prior st.previous) (w+1)) st.queries 21) st.maximum 8

theorem encode_fits {st : State} (h : Fits w st) : encode w st < 2^width w := by
  have q := h.count
  have p := h.peak
  have bound : st.intervals.length*2*w ≤ 370*w :=
    Nat.mul_le_mul_right w (by have := h.size; omega)
  have digits := (packed_fits h.endpoints).trans_le (Nat.pow_le_pow_right (by decide) bound)
  rw [show width w = 370*w+(w+1)+21+8 by unfold width; omega]
  exact put_fits (put_fits (put_fits digits (prior_fits h.prev)) (by omega)) (by omega)

theorem encode_inj {st t : State} (h : Fits w st) (g : Fits w t)
    (same : encode w st = encode w t) : st = t := by
  have c := h.count
  have d := g.count
  have p := h.peak
  have q := g.peak
  unfold encode at same
  obtain ⟨a,peak⟩ := put_inj (by omega) (by omega) same
  obtain ⟨e,count⟩ := put_inj (by omega) (by omega) a
  obtain ⟨l,r⟩ := put_inj (prior_fits h.prev) (prior_fits g.prev) e
  have intervals := packed_inj h.endpoints g.endpoints l
  have previous := prior_inj h.prev g.prev r
  cases st
  cases t
  simp only at intervals previous count peak
  rw [intervals,previous,count,peak]

/-- Two transient lists suffice to describe the input to sorting and
    the input to merging. The two retained endpoints of a transition
    are accounted for separately. -/
def Buffer (w : ℕ) (xs : List Interval) : Prop :=
  Digits w xs ∧ xs.length ≤ 185 ∧ packed w xs < 2^(370*w)

theorem buffer_fits {b : ℕ} (pb : 0 < b) (room : 3*b ≤ 2^w)
    (dom : IntervalDomain b xs) (size : xs.length ≤ 185) : Buffer w xs := by
  have digits : Digits w xs := by
    intro i hi
    obtain ⟨_,_,_⟩ := dom i hi
    omega
  have bound : xs.length*2*w ≤ 370*w := Nat.mul_le_mul_right w (by omega)
  exact ⟨digits,size,(packed_fits digits).trans_le (Nat.pow_le_pow_right (by decide) bound)⟩

def TraceFits (w n b : ℕ) (st : State) : List Step → Prop
  | [] => Fits w st
  | a::rest =>
    let raw := rawRefine st.intervals a.multiplier n b
    Fits w st ∧ Buffer w raw ∧ Buffer w (sortIntervals raw) ∧
      TraceFits w n b (nextState st a) rest

private theorem counter_le {n b : ℕ} {ok : ℤ → Prop} {st final : State} {seq : List Step}
    (exec : SourceExecution ok n b final st seq) : st.queries ≤ final.queries := by
  induction seq generalizing st with
  | nil =>
    change st = final at exec
    rw [exec]
  | cons a rest ih =>
    rw [SourceExecution] at exec
    obtain ⟨_,_,_,_,_,_,pay,next⟩ := exec
    have le := ih next
    change a.queries ≤ final.queries at le
    omega

/-- All prefixes share the same fixed-width format. Counts include the
    initial value on entry, even when the remaining budget is zero. -/
theorem trace_fits {n b budget : ℕ} {ok : ℤ → Prop} (pb : 0 < b)
    (room : 4*b ≤ 2^w) (cap : capacity n b budget ≤ 185)
    (st final : State) (seq : List Step)
    (exec : SourceExecution ok n b final st seq) (endCount : final.queries ≤ 2000000)
    (bounds : EachBound n b budget st seq) (peak : st.maximum ≤ 185)
    (size : st.intervals.length ≤ 185) (prev : PriorFits w st.previous) :
    Fits w final ∧ TraceFits w n b st seq := by
  induction seq generalizing st with
  | nil =>
    change st = final at exec
    subst st
    have digit := (buffer_fits pb (show 3*b ≤ 2^w by omega) bounds size).1
    have here : Fits w final := ⟨digit,size,prev,endCount,peak⟩
    exact ⟨here,here⟩
  | cons a rest ih =>
    have count := (counter_le exec).trans endCount
    rw [SourceExecution] at exec
    obtain ⟨_,_,_,_,_,_,_,tail⟩ := exec
    rw [EachBound] at bounds
    obtain ⟨domain,pos,_,scale,_,props,after,more⟩ := bounds
    have space : 3*b ≤ 2^w := by omega
    have here : Fits w st := ⟨(buffer_fits pb space domain size).1,size,prev,count,peak⟩
    let raw := rawRefine st.intervals a.multiplier n b
    have rawDom : IntervalDomain b raw := raw_refine_domain _ _ _ _ domain
    have rawSize : raw.length ≤ 185 := (rawRefine_length_le _ _ _ _).trans (props.trans cap)
    have sorted : IntervalDomain b (sortIntervals raw) :=
      fun i hi => rawDom i ((sortIntervals_mem i raw).mp hi)
    have nextSize : (nextState st a).intervals.length ≤ 185 := after.trans cap
    have nextPeak : (nextState st a).maximum ≤ 185 := max_le peak nextSize
    have nextPrev : PriorFits w (nextState st a).previous := by
      intro s hs
      have eq : a.multiplier = s := Option.some.inj hs
      rw [pow_succ]
      omega
    obtain ⟨last,later⟩ := ih _ tail more nextPeak nextSize nextPrev
    exact ⟨last,here,buffer_fits pb space rawDom rawSize,
      buffer_fits pb space sorted (by rw [sortIntervals_length]; exact rawSize),later⟩

/-- A single code bounds one retained state. This is a joint bound for
    two states together with the two intermediate interval lists. -/
def simultaneous (w : ℕ) := 2*width w + 2*(370*w)

/-- A simultaneous snapshot of the four list values that occur at the
    boundaries of a refinement. No sharing between buffers is assumed. -/
structure Snapshot where
  before : State
  raw : List Interval
  sorted : List Interval
  after : State

structure Valid (w : ℕ) (s : Snapshot) : Prop where
  old : Fits w s.before
  raw : Buffer w s.raw
  sorted : Buffer w s.sorted
  new : Fits w s.after

def snapshotCode (w : ℕ) (s : Snapshot) :=
  put (put (put (encode w s.before) (encode w s.after) (width w))
    (packed w s.raw) (370*w)) (packed w s.sorted) (370*w)

theorem snapshot_fits {s : Snapshot} (h : Valid w s) :
    snapshotCode w s < 2^simultaneous w := by
  rw [show simultaneous w = width w + width w + 370*w + 370*w by unfold simultaneous; omega]
  exact put_fits (put_fits (put_fits (encode_fits h.old) (encode_fits h.new))
    h.raw.2.2) h.sorted.2.2

theorem snapshot_inj {s t : Snapshot} (h : Valid w s) (g : Valid w t)
    (same : snapshotCode w s = snapshotCode w t) : s = t := by
  unfold snapshotCode at same
  obtain ⟨first,z⟩ := put_inj h.sorted.2.2 g.sorted.2.2 same
  obtain ⟨states,y⟩ := put_inj h.raw.2.2 g.raw.2.2 first
  obtain ⟨x,v⟩ := put_inj (encode_fits h.new) (encode_fits g.new) states
  have before := encode_inj h.old g.old x
  have after := encode_inj h.new g.new v
  have raw := packed_inj h.raw.1 g.raw.1 y
  have sorted := packed_inj h.sorted.1 g.sorted.1 z
  cases s
  cases t
  simp only at before after raw sorted
  rw [before,after,raw,sorted]

theorem trace_head {n b : ℕ} {st : State} {seq : List Step}
    (chain : TraceFits w n b st seq) : Fits w st := by
  cases seq with
  | nil => exact chain
  | cons _ _ => exact chain.1

theorem snapshot_valid {n b : ℕ} {st : State} {a : Step} {tail : List Step}
    (chain : TraceFits w n b st (a::tail)) :
    let raw := rawRefine st.intervals a.multiplier n b
    Valid w ⟨st,raw,sortIntervals raw,nextState st a⟩ := by
  rw [TraceFits] at chain
  exact ⟨chain.1,chain.2.1,chain.2.2.1,trace_head chain.2.2.2⟩

def Stored (f : ℤ → Bool) (n e x b initial budget w : ℕ) : Prop :=
  let st := initialState b initial
  let r := runPublic f n e x b st budget
  Fits w r.state ∧ encode w r.state < 2^width w ∧
    ∃ seq, SourceExecution (fun t => f t = true) n b r.state st seq ∧
      seq.length ≤ r.calls ∧ TraceFits w n b st seq

theorem stored {n e x b initial budget : ℕ} {f : ℤ → Bool}
    (pb : 0 < b) (room : 4*b ≤ 2^w) (cap : capacity n b budget ≤ 185)
    (limit : initial+budget ≤ 2000000)
    (run : Bounded f n e x b initial budget 185 370000000) :
    Stored f n e x b initial budget w := by
  obtain ⟨_,_,charge,_,_,seq,exec,depth,bounds,_⟩ := run
  obtain ⟨last,chain⟩ := trace_fits pb room cap _ _ seq exec (charge.trans limit)
    bounds (by simp [initialState]) (by simp [initialState]) (by simp [PriorFits,initialState])
  exact ⟨last,encode_fits last,seq,exec,depth,chain⟩

theorem storage256 (f : ℤ → Bool) (n e x : ℕ) (size : 2^255 ≤ n ∧ n < 2^256)
    (initial budget : ℕ) (limit : initial+budget ≤ 2000000) :
    Phase f n e x (2^240) initial budget 242 263 937024000000 ∧
    Stored f n e x (2^240) initial budget 242 ∧ width 242 = 89812 ∧
    simultaneous 242 = 358704 := by
  have phase := phase256 f n e x size initial budget (by omega)
  have h : Parameters n ((2^240 : ℕ) : ℤ) := by constructor <;> omega
  exact ⟨phase,stored (by omega) (by omega) (default_capacity h (by omega) (by omega))
    limit phase.1,rfl,rfl⟩

theorem storage768 (f : ℤ → Bool) (n e x : ℕ) (size : 2^767 ≤ n ∧ n < 2^768)
    (initial budget : ℕ) (limit : initial+budget ≤ 2000000) :
    Phase f n e x (2^752) initial budget 754 775 9096256000000 ∧
    Stored f n e x (2^752) initial budget 754 ∧ width 754 = 279764 ∧
    simultaneous 754 = 1117488 := by
  have phase := phase768 f n e x size initial budget (by omega)
  have h : Parameters n ((2^752 : ℕ) : ℤ) := by constructor <;> omega
  exact ⟨phase,stored (by omega) (by omega) (default_capacity h (by omega) (by omega))
    limit phase.1,rfl,rfl⟩

#print axioms put_fits
#print axioms put_inj
#print axioms packed_fits
#print axioms packed_inj
#print axioms prior_fits
#print axioms prior_inj
#print axioms encode_fits
#print axioms encode_inj
#print axioms buffer_fits
#print axioms trace_fits
#print axioms snapshot_fits
#print axioms snapshot_inj
#print axioms trace_head
#print axioms snapshot_valid
#print axioms stored
#print axioms storage256
#print axioms storage768

end Cryptopals.IntervalStorage
