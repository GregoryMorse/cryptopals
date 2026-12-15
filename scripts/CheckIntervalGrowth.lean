import PaddingWholeWork47
import PaddingWindowThreshold48
import PaddingMergedSeparation47
import PaddingPublicEarlyController47
import Mathlib.Tactic.Ring

/-!
Amortized bounds for disjoint lists of closed integer intervals.

Count every proposed quotient, including empty intersections. Each retained
interval lies in one residue band at the previous scale. The change in scale
pays for all extra pieces by summing their widths across disjoint intervals.
The bounds are deterministic and also apply to unfinished prefixes.
-/

set_option autoImplicit false

namespace Cryptopals.IntervalGrowth

open PaddingIntervals PaddingOracleHistory PaddingOracleSourceTrace
open PaddingSourceController PaddingRefinementWork47 PaddingQuotientSpan48
open PaddingWindowThreshold48 PaddingSignedMultiReadout47 PaddingMergedSeparation47
open PaddingPublicEarlyController47 PaddingPublicIntervalReadout47
open PaddingSourceSeek PaddingSourceSingle

/-- Sufficient inequalities for the two byte widths. -/
structure Parameters (n b : ℤ) : Prop where
  large : 2^72 ≤ b
  wide : 16*b ≤ n
  upper : n < 65536*b

variable {b n : ℤ}

private theorem Parameters.pos (h : Parameters n b) : 0 < b ∧ 0 < n := by
  obtain ⟨_,_,_⟩ := h
  omega

/-- The gap to the next band exceeds a single increment. Thus consecutive
    residues inside one surviving interval increase without wrapping. -/
theorem width_product {s l u : ℤ} (pos : 0 < s) (room : s + 3*b ≤ n)
    (ord : l ≤ u) (all : ∀ x, l ≤ x → x ≤ u → PrefixAccepted (x*s) n b) :
    (u-l)*s ≤ b-1 := by
  have start := all l le_rfl ord
  unfold PrefixAccepted at start
  have walk (k : ℕ) (limit : l + k ≤ u) :
      ((l + k)*s) % n = (l*s) % n + k*s := by
    induction k with
    | zero => simp
    | succ k ih =>
      have here := all (l+k) (by omega) (by omega)
      unfold PrefixAccepted at here
      have bound : 0 ≤ ((l+k)*s) % n + s ∧ ((l+k)*s) % n + s < n := by omega
      rw [Nat.cast_succ, ← add_assoc, add_mul, one_mul, Int.add_emod,
        Int.emod_eq_of_lt (by omega : 0 ≤ s) (by omega : s < n),
        Int.emod_eq_of_lt bound.1 bound.2, ih (by omega)]
      ring
  have stop := all u ord le_rfl
  unfold PrefixAccepted at stop
  have reach := walk (u-l).toNat (by omega)
  rw [Int.toNat_of_nonneg (by omega : 0 ≤ u-l), show l+(u-l) = u by omega] at reach
  omega

def Narrow (b s : ℤ) (xs : List Interval) :=
  ∀ x ∈ xs, (x.2-x.1)*s ≤ b-1

theorem refined_narrow (h : Parameters n b) (xs : List Interval)
    (domain : IntervalDomain b xs) (s : ℤ) (pos : 0 < s) (room : s + 3*b ≤ n) :
    Narrow b s (PaddingOracleHostMerge.refine xs s n b) := by
  intro i hi
  obtain ⟨lo,ord,_⟩ := refine_domain b n s xs domain i hi
  have positive := h.pos
  have wide := h.wide
  apply width_product pos room ord
  intro x left right
  have kept := (PaddingOracleHostMerge.refine_exact xs s n b x).mp
    ⟨i,hi,left,right⟩
  exact ((candidate_after_iff xs s n b x pos positive.2 (by omega)
    positive.1 (by omega)).mp kept).2

/-- Clear the division once. Keep the rounding loss separate from
    the length of the scaled interval. -/
private theorem quota (h : Parameters n b) (i : Interval) (t : ℤ)
    (ord : i.1 ≤ i.2) (pos : 0 < t) :
    ((quotientCount i t n b : ℤ)-1)*n ≤ (i.2-i.1)*t + b-1 := by
  have positive := h.pos
  have d : 0 ≤ i.2-i.1 := by omega
  have mul := Int.mul_nonneg d pos.le
  have nonneg : 0 ≤ ((i.2-i.1)*t+b-1)/n := Int.ediv_nonneg (by omega) positive.2.le
  have estimate := quotient_count_le_span_ratio i t n b ord pos.le positive.2 positive.1
  exact (Int.le_ediv_iff_mul_le positive.2).mp (by omega)

/-- When there is an extra piece, reserve half a modulus per piece
    to absorb both the old width and the division error. -/
private theorem excess (h : Parameters n b) (i : Interval)
    (s t c : ℤ) (ord : i.1 ≤ i.2) (pos : 0 < t) (cost : 0 ≤ c)
    (narrow : (i.2-i.1)*s ≤ b-1) (inc : t ≤ s+c) :
    ((quotientCount i t n b : ℤ)-1)*n ≤ 2*(i.2-i.1)*c := by
  have d : 0 ≤ i.2-i.1 := by omega
  have part := quota h i t ord pos
  have change := Int.mul_le_mul_of_nonneg_left inc d
  rw [Int.mul_add] at change
  by_cases small : (quotientCount i t n b : ℤ) ≤ 1
  · exact (mul_nonpos_of_nonpos_of_nonneg (by omega) h.pos.2.le).trans
      (Int.mul_nonneg (by omega) cost)
  have spare := Int.mul_le_mul_of_nonneg_right
    (show (1:ℤ) ≤ (quotientCount i t n b : ℤ)-1 by omega) h.pos.2.le
  have wide := h.wide
  linarith only [part,spare,narrow,wide,change,h.pos.1]

/-- Telescoping the disjoint spans removes the list-length factor from
    the charge for an increment. -/
private theorem pack (h : Parameters n b) (s t c : ℤ) (pos : 0 < t)
    (cost : 0 ≤ c) (inc : t ≤ s+c) (xs : List Interval) (left : ℤ)
    (bound : left ≤ 3*b) (starts : ∀ i ∈ xs, left ≤ i.1)
    (domain : IntervalDomain b xs) (sep : SignedSeparated xs) (small : Narrow b s xs) :
    ((proposalCount xs t n b : ℤ) - xs.length)*n ≤ 2*(3*b-left)*c := by
  induction xs generalizing left with
  | nil =>
    simp only [proposalCount, List.length_nil, Nat.cast_zero, sub_zero, zero_mul]
    exact Int.mul_nonneg (by omega) cost
  | cons i rest ih =>
    obtain ⟨_,ord,hi⟩ := domain i (by simp)
    have lo := starts i (by simp)
    obtain ⟨first,tail⟩ := List.pairwise_cons.mp sep
    have a := excess h i s t c ord pos cost (small i (by simp)) inc
    have z := ih i.2 (by omega)
      (fun j hj => (first j hj).le)
      (fun j hj => domain j (List.mem_cons_of_mem _ hj)) tail
      (fun j hj => small j (List.mem_cons_of_mem _ hj))
    have gap := Int.mul_nonneg (show 0 ≤ i.1-left by omega) cost
    simp only [proposalCount, List.length_cons, Nat.cast_add, Nat.cast_one]
    linarith only [a,z,gap]

theorem linear_proposals (h : Parameters n b) (s t : ℤ) (c : ℕ)
    (pos : 0 < t) (inc : t ≤ s+c) (xs : List Interval) (domain : IntervalDomain b xs)
    (sep : SignedSeparated xs) (small : Narrow b s xs) :
    ((proposalCount xs t n b : ℤ) - xs.length)*n ≤ 2*b*c := by
  have le := pack h s t c pos (by omega) inc xs (2*b) (by have := h.pos; omega)
    (fun i hi => (domain i hi).1) domain sep small
  rwa [show 3*b-2*b = b by omega] at le

/-- For a completed band, even an empty one, the difference between
    the two rounded endpoints controls the scaled index. -/
private theorem band_span (h : Parameters n b) (l u j : ℤ)
    (lo : 2*b ≤ l) (ord : l < u) (a : Band)
    (start : a.first = ceilDiv (2*b+j*n) u)
    (stop : a.last = (3*b-1+j*n)/l) (miss : a.accepted = none) :
    j*n*(u-l) ≤ ((bandQueries a : ℤ)+1)*(l*u) := by
  have pos := h.pos
  have lp : 0 < l := by omega
  have up : 0 < u := by omega
  have first := (ceil_mul_bounds (2*b+j*n) u up).2
  rw [← start] at first
  have last : 3*b-1+j*n < (a.last+1)*l :=
    (Int.ediv_lt_iff_lt_mul lp).mp (by rw [← stop]; omega)
  have length : a.last-a.first+1 ≤ (bandQueries a : ℤ) := by
    simp only [bandQueries,rejectedEnd,miss,Option.toList,List.length_nil]
    omega
  have low := Int.mul_le_mul_of_nonneg_right
    (show a.first*u ≤ 2*b+j*n+u by omega) lp.le
  have high := Int.mul_le_mul_of_nonneg_right
    (show 3*b+j*n ≤ (a.last+1)*l by omega) up.le
  have paid := Int.mul_le_mul_of_nonneg_right length (Int.mul_nonneg lp.le up.le)
  have slack := Int.mul_nonneg pos.1.le (show 0 ≤ 3*u-2*l by omega)
  linarith only [low,high,paid,slack]

/-- A nonempty band spends at least one unit. Before the last empty
    band the product of the index and the width is bounded instead. -/
private theorem band_sum {accepts : ℤ → Prop} (h : Parameters n b)
    (l u t : ℤ) (lo : 2*b ≤ l) (ord : l < u) (hi : u < 3*b)
    (rate : ℤ) (rateEq : rate = n*(u-l) ∨ rate = 3*b*l)
    (bands : List Band) (first limit : ℤ)
    (base : l*u + n*(u-l) ≤ limit)
    (initial : first*n*(u-l) ≤ limit)
    (shape : SingleShape n b (l,u) first t bands)
    (valid : ∀ a ∈ bands, BandResponses accepts a) :
    t*l*(u-l) ≤ (3*b-1)*(u-l) + limit + ((bands.map bandQueries).sum : ℤ)*rate := by
  have pos := h.pos
  have width : 0 < u-l := by omega
  have positiveL : 0 < l := by omega
  have ratePos : 0 ≤ rate := by
    rcases rateEq with rfl | rfl
    · exact Int.mul_nonneg pos.2.le width.le
    · exact Int.mul_nonneg (by omega) positiveL.le
  induction bands generalizing first limit with
  | nil => exact False.elim shape
  | cons a rest ih =>
    rw [SingleShape] at shape
    obtain ⟨_,start,stop,more⟩ := shape
    dsimp only at start stop
    have pay : 0 ≤ (bandQueries a : ℤ)*rate := Int.mul_nonneg (by omega) ratePos
    simp only [List.map_cons, List.sum_cons, Nat.cast_add]
    cases test : a.accepted with
    | some value =>
      rw [test] at more
      have response := (valid a (by simp)).2
      rw [test] at response
      have up : t*l ≤ 3*b-1+first*n :=
        (Int.le_ediv_iff_mul_le positiveL).mp (by
          rw [← stop, ← more.1]
          exact response.2.1)
      have cap := Int.mul_le_mul_of_nonneg_right up width.le
      have extra := Int.mul_nonneg
        (show 0 ≤ ((rest.map bandQueries).sum : ℤ) by omega) ratePos
      linarith only [cap,initial,pay,extra]
    | none =>
      rw [test] at more
      have advance : (first+1)*n*(u-l) ≤ limit + (bandQueries a : ℤ)*rate := by
        rcases rateEq with eq | eq
        · by_cases gap : l*u ≤ first*n*(u-l)
          · have nonempty := window_nonempty_of_gap l u n b first pos.1 positiveL ord.le gap
            change ceilDiv (2*b+first*n) u ≤ (3*b-1+first*n)/l at nonempty
            rw [← start, ← stop] at nonempty
            have unit : (1:ℤ) ≤ bandQueries a := by
              simp only [bandQueries,rejectedEnd,test,Option.toList,List.length_nil]
              omega
            have paid := Int.mul_le_mul_of_nonneg_right unit ratePos
            rw [eq] at paid ⊢
            linarith only [initial,paid]
          · linarith only [gap,base,pay]
        · have scaled := band_span h l u first lo ord a start stop test
          have ge : l*u ≤ rate := by
            rw [eq,Int.mul_comm (3*b)]
            exact Int.mul_le_mul_of_nonneg_left hi.le positiveL.le
          have paid := Int.mul_le_mul_of_nonneg_left ge (show 0 ≤ (bandQueries a : ℤ) by omega)
          linarith only [scaled,base,paid]
      have tail := ih (first+1) (limit+(bandQueries a : ℤ)*rate)
        (by omega) advance more (fun j hj => valid j (List.mem_cons_of_mem _ hj))
      linarith only [tail]

/-- At a change of scale on a single interval, keep the width factor
    until after dividing by the lower endpoint. -/
private theorem single_span {accepts : ℤ → Prop} (h : Parameters n b)
    (l u s t : ℤ) (lo : 2*b ≤ l) (ord : l < u) (hi : u < 3*b)
    (narrow : (u-l)*s ≤ b-1) (bands : List Band)
    (shape : SingleShape n b (l,u) (ceilDiv (2*(u*s-2*b)) n) t bands)
    (valid : ∀ a ∈ bands, BandResponses accepts a) (positive : 0 < t) :
    2*b*(t*(u-l)) ≤ 12*b*b + (((bands.map bandQueries).sum : ℤ)+1)*n*(u-l) ∧
    2*(t*(u-l)) ≤ 12*b+n+6*b*((bands.map bandQueries).sum : ℤ) := by
  have pos := h.pos
  have width : 0 < u-l := by omega
  have first := (ceil_mul_bounds (2*(u*s-2*b)) n pos.2).2
  have ceil := Int.mul_le_mul_of_nonneg_right first.le width.le
  have used := Int.mul_le_mul_of_nonneg_left narrow (show 0 ≤ u by omega)
  have size := Int.mul_le_mul_of_nonneg_right hi.le pos.1.le
  have square := Int.mul_le_mul_of_nonneg_right (show l ≤ 3*b by omega) (show 0 ≤ u by omega)
  have leftover := Int.mul_le_mul_of_nonneg_right (show u-l ≤ b by omega) pos.1.le
  have budget (rate : ℤ) (eq : rate = n*(u-l) ∨ rate = 3*b*l) :
      t*l*(u-l) ≤ 12*b*b + n*(u-l) + ((bands.map bandQueries).sum : ℤ)*rate := by
    have charge := band_sum h l u t lo ord hi rate eq bands _ (9*b*b+n*(u-l))
      (by linarith only [square,size])
      (by have z := Int.mul_nonneg pos.1.le width.le
          have sq := Int.mul_nonneg pos.1.le pos.1.le
          linarith only [ceil,used,size,z,lo,ord,pos.1,sq]) shape valid
    linarith only [charge,leftover,width]
  constructor
  · have scaled := Int.mul_le_mul_of_nonneg_left lo (Int.mul_nonneg positive.le width.le)
    linarith only [budget _ (Or.inl rfl),scaled]
  · have large := Int.mul_le_mul_of_nonneg_left lo pos.1.le
    have narrowWidth := Int.mul_le_mul_of_nonneg_left (show 2*(u-l) ≤ l by omega) pos.2.le
    apply le_of_mul_le_mul_right _ (show 0 < l by omega)
    linarith only [budget _ (Or.inr rfl),large,narrowWidth]

private theorem single_charge {accepts : ℤ → Prop} (h : Parameters n b)
    (l u s t : ℤ) (lo : 2*b ≤ l) (ord : l < u) (hi : u < 3*b)
    (narrow : (u-l)*s ≤ b-1) (bands : List Band)
    (shape : SingleShape n b (l,u) (ceilDiv (2*(u*s-2*b)) n) t bands)
    (valid : ∀ a ∈ bands, BandResponses accepts a) (pos : 0 < t)
    (limited : (bands.map bandQueries).sum ≤ 2^31) :
    t ≤ 7*b ∧ (proposalCount [(l,u)] t n b : ℤ)*n ≤
      2*n + 3*b*((bands.map bandQueries).sum : ℤ) := by
  obtain ⟨charge,total⟩ := single_span h l u s t lo ord hi narrow bands shape valid pos
  let c : ℤ := (bands.map bandQueries).sum
  change 2*b*(t*(u-l)) ≤ 12*b*b + (c+1)*n*(u-l) at charge
  have big := h.large
  have wide := h.wide
  have posB := h.pos.1
  have cost : 0 ≤ c ∧ c ≤ 2^31 := by unfold c; omega
  have factor : 0 < (c+1)*n := Int.mul_pos (by omega) h.pos.2
  have cap : (c+1)*n ≤ 2*b*b := by
    have scale := Int.mul_le_mul_of_nonneg_left h.upper.le (show 0 ≤ c+1 by omega)
    have small := Int.mul_le_mul_of_nonneg_right
      (show (c+1)*65536 ≤ 2*b by omega) posB.le
    linarith only [scale,small]
  have width : 1 ≤ u-l := by omega
  constructor
  · have right := Int.mul_le_mul_of_nonneg_right cap (show 0 ≤ u-l by omega)
    have loss := Int.mul_le_mul_of_nonneg_left width (Int.mul_nonneg posB.le posB.le)
    apply le_of_mul_le_mul_right _ (show 0 < 2*b*(u-l) from Int.mul_pos (by omega) (by omega))
    linarith only [charge,right,loss]
  · have count := quota h (l,u) t ord.le pos
    dsimp only at count
    simp only [proposalCount,Nat.add_zero]
    linarith only [count,total,wide,posB]

private theorem linear_scale {start hit : ℤ} {bands : List Band}
    (shape : LinearShape start hit bands) :
    hit < start + ((bands.map bandQueries).sum : ℤ) := by
  unfold LinearShape at shape
  rw [shape]
  simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, bandQueries,
    rejectedEnd, Option.toList, List.length_cons, List.length_nil]
  omega

private theorem initial_charge (h : Parameters n b) (t : ℤ) (bands : List Band)
    (pos : 0 < t) (shape : LinearShape (ceilDiv n (3*b)) t bands)
    (limited : (bands.map bandQueries).sum ≤ 2^31) :
    t ≤ 7*b ∧
    (proposalCount [(2*b,3*b-1)] t n b : ℤ)*n ≤ 2*n + 3*b*((bands.map bandQueries).sum : ℤ) := by
  have large := h.large
  have wide := h.wide
  have upper := h.upper
  have m := linear_scale shape
  have ceil := (ceil_mul_bounds n (3*b) (by omega)).2
  have small : ceilDiv n (3*b) ≤ 65536 :=
    (ceiling_division _ _ _ (by omega)).mpr (by omega)
  constructor
  · omega
  · have growth := Int.mul_nonneg (show 0 ≤ ((bands.map bandQueries).sum : ℤ) by omega) h.pos.1.le
    have bound := Int.mul_le_mul_of_nonneg_right m.le h.pos.1.le
    have count := quota h (2*b,3*b-1) t (by dsimp; omega) pos
    dsimp only at count
    simp only [proposalCount,Nat.add_zero]
    linarith only [bound,growth,ceil,wide,large,pos,count]

/-- Divide only after summing all charges. -/
def capacity (n b : ℤ) (used : ℕ) := ((2*n + 3*b*used)/n).toNat

theorem cap_iff (h : Parameters n b) (used m : ℕ) :
    m ≤ capacity n b used ↔ (m:ℤ)*n ≤ 2*n + 3*b*used := by
  have pos := h.pos
  have net := Int.mul_nonneg (show 0 ≤ 3*b by omega) (show 0 ≤ (used:ℤ) by omega)
  have nonneg := Int.ediv_nonneg (show 0 ≤ 2*n + 3*b*used by omega) pos.2.le
  unfold capacity
  rw [← Int.le_ediv_iff_mul_le pos.2]
  omega

theorem cap_mono (h : Parameters n b) : Monotone (capacity n b) := by
  intro i j ij
  rw [cap_iff h]
  have pos := h.pos
  have start := (cap_iff h i _).mp le_rfl
  have more := Int.mul_le_mul_of_nonneg_left (show (i:ℤ) ≤ j by omega)
    (show 0 ≤ 3*b by omega)
  omega

/-- The state invariant is measured from the start of this computation.
    A pre-existing query counter does not increase the available budget. -/
structure Controlled (n b : ℤ) (used : ℕ) (st : State) : Prop where
  domain : IntervalDomain b st.intervals
  disjoint : SignedSeparated st.intervals
  size : st.intervals.length ≤ capacity n b used
  peak : st.maximum ≤ capacity n b used
  first : st.previous = none → st.intervals = [(2*b,3*b-1)]
  prior : ∀ s, st.previous = some s → s ≤ 7*b+used ∧ Narrow b s st.intervals

theorem initial_control (h : Parameters n b) (initial : ℕ) :
    Controlled n b 0 (initialState b initial) := by
  have one : 1 ≤ capacity n b 0 := by
    rw [cap_iff h]
    simp only [Nat.cast_zero, Nat.cast_one, one_mul, mul_zero, add_zero]
    have := h.pos
    omega
  refine ⟨(initial_state_domain b initial h.pos.1).1, ?_, one, one, fun _ => rfl, ?_⟩
  · simp [initialState,SignedSeparated]
  · simp [initialState]

/-- The increment bound is per transition and independent of the number
    of disjoint components before it. -/
theorem transition_charge {st : State} {used : ℕ} {accepts : ℤ → Prop}
    (h : Parameters n b) (controlled : Controlled n b used st)
    (step : Step) (active : sourceDone st.intervals = false)
    (pos : 0 < step.multiplier) (shape : SearchShape n b st step)
    (valid : ∀ a ∈ step.bands, BandResponses accepts a)
    (limited : used + (step.bands.map bandQueries).sum ≤ 2^31) :
    let c := (step.bands.map bandQueries).sum
    step.multiplier ≤ 7*b + ((used+c : ℕ) : ℤ) ∧
    proposalCount st.intervals step.multiplier n b ≤ capacity n b (used+c) := by
  dsimp only
  have posB := h.pos
  have le : 0 ≤ 3*b*(used:ℤ) := Int.mul_nonneg (by omega) (by omega)
  rw [cap_iff h, Nat.cast_add, Int.mul_add (3*b)]
  unfold SearchShape at shape
  cases prev : st.previous with
  | none =>
    rw [prev] at shape
    rw [controlled.first prev]
    have a := initial_charge h _ _ pos shape (by omega)
    exact ⟨by omega,by omega⟩
  | some s =>
    rw [prev] at shape
    have prior := controlled.prior s prev
    have domain := controlled.domain
    cases xs : st.intervals with
    | nil => simp [xs] at shape
    | cons i rest =>
      cases rest with
      | nil =>
        obtain ⟨l,u⟩ := i
        rw [xs] at shape active
        have member : (l,u) ∈ st.intervals := by simp [xs]
        have inside := domain _ member
        have narrow := prior.2 _ member
        simp only [sourceDone,decide_eq_false_iff_not] at active
        have ordered : l < u := by dsimp at inside; omega
        have a := single_charge h l u s _ inside.1 ordered inside.2.2 narrow _ shape valid (by exact pos) (by omega)
        exact ⟨by omega,by omega⟩
      | cons j tail =>
        rw [xs] at shape
        have value := linear_scale shape.2
        have bound : step.multiplier ≤ s + ((step.bands.map bandQueries).sum : ℤ) := by omega
        rw [← xs]
        have charge := linear_proposals h _ _ _ pos bound _ domain controlled.disjoint prior.2
        have size := (cap_iff h _ _).mp controlled.size
        have added := Int.mul_nonneg posB.1.le
          (show 0 ≤ ((step.bands.map bandQueries).sum : ℤ) by omega)
        exact ⟨by omega,by linarith only [charge,size,added]⟩

theorem advance {st : State} {used : ℕ} {accepts : ℤ → Prop}
    (h : Parameters n b) (controlled : Controlled n b used st)
    (step : Step) (active : sourceDone st.intervals = false)
    (pos : 0 < step.multiplier) (shape : SearchShape n b st step)
    (valid : ∀ a ∈ step.bands, BandResponses accepts a)
    (after : step.after = PaddingOracleHostMerge.refine st.intervals step.multiplier n b)
    (limited : used + (step.bands.map bandQueries).sum ≤ 2^31) :
    let c := (step.bands.map bandQueries).sum
    proposalCount st.intervals step.multiplier n b ≤ capacity n b (used+c) ∧
      Controlled n b (used+c) (nextState st step) := by
  obtain ⟨scale,work⟩ := transition_charge h controlled step active pos shape valid limited
  have peak := controlled.peak.trans (cap_mono h
    (Nat.le_add_right used (step.bands.map bandQueries).sum))
  have count := refine_length_le st.intervals step.multiplier n b
  rw [← after] at count
  have wide := h.wide
  have big := h.large
  have room : step.multiplier + 3*b ≤ n := by omega
  dsimp only
  refine ⟨work, ?_⟩
  constructor
  · change IntervalDomain b step.after
    rw [after]
    exact refine_domain _ _ _ _ controlled.domain
  · change SignedSeparated step.after
    rw [after]
    exact refine_separated _ _ _ _
  · dsimp [nextState]; omega
  · dsimp [nextState]; omega
  · simp [nextState]
  · intro s hs
    have heq : step.multiplier = s := Option.some.inj hs
    subst s
    refine ⟨scale, ?_⟩
    change Narrow b step.multiplier step.after
    rw [after]
    exact refined_narrow h _ controlled.domain _ pos room

open PaddingWholeWork47

open PaddingOracleHostRefine PaddingOracleHostMerge

private theorem retained {parent piece : Interval} {s q : ℤ} (pos : 0 < s)
    (keep : retainProposal parent s q n b = some piece) :
    parent.1 ≤ piece.1 ∧ piece.2 ≤ parent.2 ∧
    2*b ≤ piece.1*s-q*n ∧ piece.2*s-q*n < 3*b := by
  unfold retainProposal at keep
  dsimp only at keep
  split at keep
  · rename_i ord
    have eq := Option.some.inj keep
    subst piece
    have left := (refinement_exact parent s q n b _ pos).mp ⟨le_rfl,ord⟩
    have right := (refinement_exact parent s q n b _ pos).mp ⟨ord,le_rfl⟩
    exact ⟨left.1.1,right.1.2,left.2.1,right.2.2⟩
  · contradiction

/-- Distinct quotients contribute strictly ordered pieces, including
    when empty proposals have been filtered out. -/
private theorem pieces (h : Parameters n b) (parent : Interval) (s : ℤ) (pos : 0 < s) :
    SignedSeparated (refineOne parent s n b) := by
  unfold SignedSeparated refineOne
  dsimp only
  apply List.pairwise_filterMap.mpr
  rw [intRange, List.pairwise_map]
  apply List.Pairwise.imp _ List.pairwise_lt_range
  intro i j ij x hx y hy
  have a := (retained pos hx).2.2.2
  have z := (retained pos hy).2.2.1
  have gap := Int.mul_le_mul_of_nonneg_right
    (show (i:ℤ)+1 ≤ (j:ℤ) by omega) h.pos.2.le
  have wide := h.wide
  apply lt_of_mul_lt_mul_right _ pos.le
  linarith only [a,z,gap,wide,h.pos.1]

/-- Pieces from different parents inherit their strict separation. -/
theorem raw_ordered (h : Parameters n b) (xs : List Interval) (s : ℤ)
    (pos : 0 < s) (sep : SignedSeparated xs) :
    SignedSeparated (rawRefine xs s n b) := by
  refine List.pairwise_flatMap.mpr ⟨fun p _ => pieces h p s pos,?_⟩
  apply List.Pairwise.imp _ sep
  intro a z gap x hx y hy
  obtain ⟨i,_,keepX⟩ := List.mem_filterMap.mp hx
  obtain ⟨j,_,keepY⟩ := List.mem_filterMap.mp hy
  exact lt_of_le_of_lt (retained pos keepX).2.1
    (lt_of_lt_of_le gap (retained pos keepY).1)

/-- The measured insertion sort on a separated list compares only
    adjacent entries. This is the exact count, including empty input. -/
private theorem sorted_cost (xs : List Interval) (dom : IntervalDomain b xs)
    (sep : SignedSeparated xs) :
    sortMeasured xs = (xs,xs.length-1) := by
  induction xs with
  | nil => rfl
  | cons a rest ih =>
    obtain ⟨before,tail⟩ := List.pairwise_cons.mp sep
    have recur := ih (fun i hi => dom i (List.mem_cons_of_mem _ hi)) tail
    cases rest with
    | nil => simp [sortMeasured,insertMeasured]
    | cons z zs =>
      have lt : lexBefore a z := Or.inl
        (lt_of_le_of_lt (dom a (by simp)).2.1 (before z (by simp)))
      rw [sortMeasured,recur]
      simp only [insertMeasured,lt,ite_true,List.length_cons]
      simp

theorem linear_sort (h : Parameters n b) (xs : List Interval) (s : ℤ)
    (pos : 0 < s) (dom : IntervalDomain b xs) (sep : SignedSeparated xs) :
    (sortMeasured (rawRefine xs s n b)).2 ≤ proposalCount xs s n b := by
  rw [sorted_cost _ (raw_refine_domain b n s xs dom) (raw_ordered h xs s pos sep)]
  exact (Nat.sub_le _ _).trans (rawRefine_length_le _ _ _ _)

/-- The arithmetic in an interval refinement, before discarding empty
    intersections. All bounds are strict on the upper end. -/
def RowBits (n b s : ℤ) (i : Interval) : Prop :=
  let v := 32*b*b
  let lo := i.1*s-(3*b-1)
  let hi := i.2*s-2*b
  0 ≤ i.1*s ∧ i.1*s < v ∧ 0 ≤ i.2*s ∧ i.2*s < v ∧
  -v < lo ∧ lo < v ∧ 0 ≤ hi ∧ hi < v ∧
  ∀ q ∈ intRange (max 0 (ceilDiv lo n)) (hi/n),
    0 ≤ q ∧ q < s ∧ 0 ≤ q*n ∧ q*n < v ∧
    0 ≤ 2*b+q*n ∧ 2*b+q*n < v ∧
    0 ≤ 3*b-1+q*n ∧ 3*b-1+q*n < v

theorem row_bits (h : Parameters n b) {s : ℤ} (pos : 0 < s) (scale : s < 8*b)
    {i : Interval} (domain : 2*b ≤ i.1 ∧ i.1 ≤ i.2 ∧ i.2 < 3*b) :
    RowBits n b s i := by
  have pb := h.pos.1
  have pn := h.pos.2
  have wide := h.wide
  have bb := Int.mul_le_mul_of_nonneg_left (show 1 ≤ b by omega) pb.le
  have prod := Int.mul_le_mul_of_nonneg_right domain.2.1 pos.le
  have low := Int.mul_le_mul_of_nonneg_left (show 1 ≤ s by omega)
    (show 0 ≤ i.1 by omega)
  have high := Int.mul_le_mul_of_nonneg_right domain.2.2.le pos.le
  have top := Int.mul_le_mul_of_nonneg_left scale.le (show 0 ≤ 3*b by omega)
  have lt : i.2*s < n*s :=
    Int.mul_lt_mul_of_pos_right (show i.2 < n by omega) pos
  have lim : 32*b*b = 32*(b*b) := by ring
  have lim' : 3*b*(8*b) = 24*(b*b) := by ring
  rw [Int.mul_one] at bb low
  unfold RowBits
  dsimp only
  refine ⟨by omega,by omega,by omega,by omega,by omega,by omega,by omega,by omega,?_⟩
  intro q hq
  rw [intRange_mem] at hq
  have qpos := (le_max_left _ _).trans hq.1
  have qn := (Int.le_ediv_iff_mul_le pn).mp hq.2
  have qn0 := Int.mul_nonneg qpos pn.le
  have qt : q < s := by
    by_contra! hle
    have le := Int.mul_le_mul_of_nonneg_right hle pn.le
    rw [Int.mul_comm s n] at le
    omega
  exact ⟨qpos,qt,qn0,by omega,by omega,by omega,by omega,by omega⟩

theorem width_bits (w : ℕ) :
    32*(2:ℤ)^w*2^w = 2^(w+w+5) := by
  rw [pow_add,pow_add]
  ring

/-- Each row measures the proposals before filtering and the retained
    components after merging. No unfiltered trace storage is assumed. -/
def EachBound (n b : ℤ) (budget : ℕ) (st : State) : List Step → Prop
  | [] => IntervalDomain b st.intervals
  | a :: rest =>
    IntervalDomain b st.intervals ∧
    0 < a.multiplier ∧ a.multiplier ≤ 7*b+budget ∧
    a.multiplier < 8*b ∧ (∀ i ∈ st.intervals, RowBits n b a.multiplier i) ∧
    proposalCount st.intervals a.multiplier n b ≤ capacity n b budget ∧
    a.after.length ≤ capacity n b budget ∧
    EachBound n b budget (nextState st a) rest

private theorem queries_mono {st final : State} {accepts : ℤ → Prop}
    {steps : List Step} (exec : SourceExecution accepts n b final st steps) :
    st.queries ≤ final.queries := by
  induction steps generalizing st with
  | nil =>
    change st = final at exec
    rw [exec]
  | cons a rest ih =>
    rw [SourceExecution] at exec
    obtain ⟨_,_,_,_,_,_,counter,tail⟩ := exec
    have le := ih tail
    change a.queries ≤ final.queries at le
    omega

private theorem chain {accepts : ℤ → Prop} (h : Parameters n b) (budget : ℕ)
    (limit : budget ≤ 2^31) (st final : State) (steps : List Step)
    (used : ℕ) (controlled : Controlled n b used st)
    (exec : SourceExecution accepts n b final st steps)
    (cap : used + final.queries ≤ st.queries + budget) :
    let k := capacity n b budget
    final.maximum ≤ k ∧ final.intervals.length ≤ k ∧
    EachBound n b budget st steps ∧
    proposalsAlong n b st steps ≤ steps.length*k ∧
    sortComparisonsAlong n b st steps ≤ steps.length*k := by
  induction steps generalizing st used with
  | nil =>
    change st = final at exec
    subst st
    have bound := cap_mono h (show used ≤ budget by omega)
    exact ⟨controlled.peak.trans bound,controlled.size.trans bound,controlled.domain,
      by simp [proposalsAlong],by simp [sortComparisonsAlong]⟩
  | cons a rest ih =>
    rw [SourceExecution] at exec
    obtain ⟨active,pos,shape,valid,_,after,counter,later⟩ := exec
    let c := (a.bands.map bandQueries).sum
    have next : (nextState st a).queries = st.queries+c := counter
    have lower := queries_mono later
    have fits : used+c ≤ budget := by omega
    obtain ⟨paid,progress⟩ := advance h controlled a active pos shape valid after
      (fits.trans limit)
    have mono := cap_mono h fits
    have one := paid.trans mono
    have size : a.after.length ≤ capacity n b budget := progress.size.trans mono
    have scale := (progress.prior a.multiplier rfl).1
    change a.multiplier ≤ 7*b + ((used+c : ℕ) : ℤ) at scale
    have small : a.multiplier < 8*b := by have large := h.large; omega
    have sorted := (linear_sort h _ _ pos controlled.domain controlled.disjoint).trans one
    obtain ⟨peak,last,each,props,sorts⟩ := ih (nextState st a) (used+c)
      progress later (by omega)
    refine ⟨peak,last,⟨controlled.domain,pos,by omega,small,
      fun i hi => row_bits h pos small (controlled.domain i hi),one,size,each⟩,?_,?_⟩
    · rw [proposalsAlong,List.length_cons,Nat.succ_mul,Nat.add_comm]
      exact Nat.add_le_add props one
    · rw [sortComparisonsAlong,List.length_cons,Nat.succ_mul,Nat.add_comm]
      exact Nat.add_le_add sorts sorted

/-- Bounds for all completed refinements of any valid prefix. The last,
    incomplete selection contributes no refinement. -/
theorem prefix_cost {accepts : ℤ → Prop} (h : Parameters n b)
    (initial budget : ℕ) (limit : budget ≤ 2^31)
    (final : State) (steps : List Step)
    (exec : SourceExecution accepts n b final (initialState b initial) steps)
    (depth : steps.length ≤ budget) (charge : final.queries ≤ initial + budget) :
    let k := capacity n b budget
    let st := initialState b initial
    final.maximum ≤ k ∧ final.intervals.length ≤ k ∧ EachBound n b budget st steps ∧
    proposalsAlong n b st steps ≤ budget*k ∧
    mergePassesAlong n b st steps ≤ budget*k ∧
    sortComparisonsAlong n b st steps ≤ budget*k := by
  obtain ⟨peak,last,each,proposed,sorted⟩ :=
    chain h budget limit _ _ _ 0 (initial_control h initial) exec (by
      simpa only [Nat.zero_add,initialState] using charge)
  have total := proposed.trans (Nat.mul_le_mul_right _ depth)
  exact ⟨peak,last,each,total,(mergePassesAlong_le_proposalsAlong _ _ _ _).trans total,
    sorted.trans (Nat.mul_le_mul_right _ depth)⟩

/-- The early result does not store a history. This logical witness is
    built by induction on its defining equations, using exactly the
    selected step at each recursive call. -/
def Recorded (accepts : ℤ → Prop) (n b : ℤ) (st : State) (r : EarlyReport) : Prop :=
  ∃ steps, SourceExecution accepts n b r.state st steps ∧
    steps.length ≤ r.calls ∧ r.state.queries ≤ st.queries + r.calls

private theorem unchanged {accepts : ℤ → Prop} {st : State} {r : EarlyReport}
    (eq : r.state = st) : Recorded accepts n b st r := by
  exact ⟨[],eq.symm, Nat.zero_le _, by rw [eq]; omega⟩

theorem public_history (f : ℤ → Bool) (n e x : ℕ) (b : ℤ) (st : State) (fuel : ℕ) :
    Recorded (fun t => f t = true) n b st (runPublic f n e x b st fuel) := by
  induction fuel using Nat.strongRecOn generalizing st with
  | ind fuel ih =>
    rw [runPublic.eq_def]
    cases read : readout st.intervals with
    | some value => exact unchanged rfl
    | none =>
      by_cases small : intervalTotal st.intervals ≤ 3
      · simp only [small, ↓reduceIte]
        exact unchanged rfl
      · simp only [small, ↓reduceIte]
        cases fuel with
        | zero => exact unchanged rfl
        | succ k =>
          let r := choose f n b st (k+1)
          have spec := choose_spec f n b st (k+1)
          cases found : (choose f n b st (k+1)).answer with
          | none =>
            simp only [found]
            exact unchanged rfl
          | some t =>
            by_cases pos : 0 < t
            · obtain ⟨shape,ok,more⟩ := spec.2.2.2 t found
              have paid : 0 < r.calls := more
              let a := selectedStep n b st r t
              let next := nextState st a
              have up : next.queries = st.queries + r.calls := rfl
              have hr : r.calls ≤ k+1 := spec.1
              obtain ⟨rest,exec,depth,total⟩ := ih (k+1-r.calls) (by omega) next
              simp only [found, dite_eq_left pos, dite_eq_left more]
              let later := runPublic f n e x b next (k+1-r.calls)
              have valid : SourceExecution (fun t => f t = true) n b later.state st (a::rest) := by
                rw [SourceExecution]
                refine ⟨readout_none _ read,pos,shape,spec.2.1,ok,rfl,?_,exec⟩
                exact congrArg (st.queries + ·) spec.2.2.1.symm
              refine ⟨a::rest,valid,?_,?_⟩
              · change (a::rest).length ≤ r.calls + later.calls
                change rest.length ≤ later.calls at depth
                rw [List.length_cons]
                omega
              · change later.state.queries ≤ st.queries + (r.calls + later.calls)
                change later.state.queries ≤ next.queries + later.calls at total
                omega
            · simp only [found,dite_eq_right pos]
              exact unchanged rfl

/-- Counts in the mathematical model. Only the returned state is retained.
    The quantified list witnesses the per-step bounds even on exhaustion. -/
def Bounded (f : ℤ → Bool) (n e x : ℕ) (b : ℤ) (initial budget k total : ℕ) : Prop :=
  let st := initialState b initial
  let r := runPublic f n e x b st budget
  r.calls ≤ budget ∧ r.powers ≤ 3 ∧ r.state.queries ≤ initial + budget ∧
  r.state.maximum ≤ k ∧ r.state.intervals.length ≤ k ∧
  ∃ steps, SourceExecution (fun t => f t = true) n b r.state st steps ∧
    steps.length ≤ r.calls ∧ EachBound n b budget st steps ∧
    proposalsAlong n b st steps ≤ total ∧
    mergePassesAlong n b st steps ≤ total ∧
    sortComparisonsAlong n b st steps ≤ total

theorem public_cost (f : ℤ → Bool) (n e x : ℕ) (h : Parameters n b)
    (initial budget : ℕ) (limit : budget ≤ 2^31) (k total : ℕ)
    (size : capacity n b budget ≤ k) (work : budget*k ≤ total) :
    Bounded f n e x b initial budget k total := by
  let st := initialState b initial
  let r := runPublic f n e x b st budget
  have calls : r.calls ≤ budget := run_public_calls_le f n e x b st budget
  obtain ⟨steps,exec,depth,charge⟩ := public_history f n e x b st budget
  change r.state.queries ≤ initial + r.calls at charge
  have charged := charge.trans (Nat.add_le_add_left calls initial)
  obtain ⟨peak,last,each,props,merged,sorted⟩ :=
    prefix_cost h initial budget limit r.state steps exec (depth.trans calls) charged
  have effort := (Nat.mul_le_mul_left budget size).trans work
  exact ⟨calls,run_public_powers_le_three f n e x b st budget,charged,
    peak.trans size,last.trans size,steps,exec,depth,each,
    props.trans effort,merged.trans effort,sorted.trans effort⟩

/-- Two plus the integer part of 6,000,000 / 32,768. -/
theorem default_capacity (h : Parameters n b) (full : 32768*b ≤ n)
    {budget : ℕ} (limit : budget ≤ 2000000) : capacity n b budget ≤ 185 := by
  apply (cap_mono h limit).trans
  by_contra! hlarge
  have lower := (cap_iff h 2000000 186).mp hlarge
  have pos := h.pos
  omega

/-- The budget may already have been partly consumed on entry. This
    bounds just the work since entry to the interval controller. -/
theorem full_width_cost (f : ℤ → Bool) (n e x : ℕ) (h : Parameters n b)
    (full : 32768*b ≤ n) (initial budget : ℕ) (limit : budget ≤ 2000000) :
    Bounded f n e x b initial budget 185 370000000 :=
  public_cost f n e x h initial budget (by omega) _ _
    (default_capacity h full limit) (by omega)

theorem width256 (f : ℤ → Bool) (n e x : ℕ) (width : 2^255 ≤ n ∧ n < 2^256)
    (initial budget : ℕ) (limit : budget ≤ 2000000) :
    Bounded f n e x (2^240) initial budget 185 370000000 :=
  full_width_cost f n e x (by constructor <;> omega) (by omega) initial budget limit

theorem width768 (f : ℤ → Bool) (n e x : ℕ) (width : 2^767 ≤ n ∧ n < 2^768)
    (initial budget : ℕ) (limit : budget ≤ 2000000) :
    Bounded f n e x (2^752) initial budget 185 370000000 :=
  full_width_cost f n e x (by constructor <;> omega) (by omega) initial budget limit

#print axioms width_product
#print axioms refined_narrow
#print axioms linear_proposals
#print axioms cap_iff
#print axioms cap_mono
#print axioms initial_control
#print axioms transition_charge
#print axioms advance
#print axioms raw_ordered
#print axioms linear_sort
#print axioms row_bits
#print axioms width_bits
#print axioms prefix_cost
#print axioms public_history
#print axioms public_cost
#print axioms default_capacity
#print axioms full_width_cost
#print axioms width256
#print axioms width768

end Cryptopals.IntervalGrowth
