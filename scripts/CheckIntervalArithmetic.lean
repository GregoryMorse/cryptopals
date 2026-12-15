import CheckIntervalGrowth
import PaddingEuclidDepth47
import PaddingFastSourceChoice47
import PaddingFastQuotientCertificate47

/-!
Cost of the interval controller. The objects below are mathematical
witnesses. They charge the last unsuccessful selection as well as the
successful ones. The full history need never be retained at run time.

The Euclidean estimates count calls and bound the intermediate integers
of the two prefix differences, without imposing a word size on Lean.
-/

set_option autoImplicit false

namespace Cryptopals.IntervalArithmetic

open PaddingFloorSumEuclid47 PaddingEuclidDepth47
open PaddingFastQuotientWindow47 PaddingFastQuotientDepth47
open PaddingFastQuotientCertificate47 PaddingFastQuotientSigned47
open PaddingFastQuotientSourceBudget47 PaddingFastSourceSingle47
open PaddingFastSourceChoice47
open PaddingIntervals PaddingSourceSeek PaddingSourceScan
open PaddingOracleHistory PaddingOracleSourceTrace PaddingSourceController
open PaddingPublicEarlyController47 PaddingPublicIntervalReadout47 IntervalGrowth

/-- A common magnitude bound is preserved even though the old divisor
    becomes the slope and the count need not strictly decrease. -/
structure Box (K c d a r : ℕ) : Prop where
  large : 2 ≤ K
  count : c ≤ K
  pos : 0 < d
  divisor : d ≤ K
  slope : a ≤ K
  offset : r ≤ K

variable {K c d a r : ℕ}

theorem smaller_count (c d a r : ℕ) (pos : 0 < d) :
    (a%d*c + r%d)/d ≤ c := by
  apply Nat.le_of_lt_succ
  rw [Nat.div_lt_iff_lt_mul pos, Nat.succ_mul, Nat.mul_comm c d]
  exact Nat.add_lt_add_of_le_of_lt (Nat.mul_le_mul_right _ (Nat.mod_lt a pos).le)
    (Nat.mod_lt r pos)

theorem Box.tail (h : Box K c d a r) (next : 0 < a%d) :
    Box K ((a%d*c + r%d)/d) (a%d) d ((a%d*c + r%d)%d) :=
  ⟨h.large,(smaller_count _ _ _ _ h.pos).trans h.count,next,
    (Nat.mod_lt a h.pos).le.trans h.divisor,h.divisor,
    (Nat.mod_lt _ h.pos).le.trans h.divisor⟩

/-- All argument tuples in the measured Euclidean recurrence, including
    the first and the final one with zero reduced slope. -/
inductive Descendant (c d a r : ℕ) : ℕ → ℕ → ℕ → ℕ → Prop
  | root : Descendant c d a r c d a r
  | tail {i m s t : ℕ} (prev : Descendant c d a r i m s t) (next : 0 < s%m) :
      Descendant c d a r ((s%m*i + t%m)/m) (s%m) m ((s%m*i + t%m)%m)

theorem Box.descendant (h : Box K c d a r) {i m s t : ℕ}
    (path : Descendant c d a r i m s t) : Box K i m s t := by
  induction path with
  | root => exact h
  | tail _ next ih => exact ih.tail next

private theorem floor_le (h : Box K c d a r) : floorSum c d a r ≤ 2*K^3 := by
  have large := h.large
  have kk : K ≤ K*K := by simpa using Nat.mul_le_mul_left K (show 1 ≤ K by omega)
  calc
    floorSum c d a r ≤ ∑ _ ∈ Finset.range c, (K*K+K) := by
      exact Finset.sum_le_sum fun i hi => (Nat.div_le_self _ _).trans
        (Nat.add_le_add (Nat.mul_le_mul h.slope
          ((Finset.mem_range.mp hi).le.trans h.count)) h.offset)
    _ = c*(K*K+K) := by simp
    _ ≤ K*(K*K+K*K) := Nat.mul_le_mul h.count (by omega)
    _ = 2*K^3 := by ring

/-- Common ceiling for the triangular product, affine numerator, both
    contributions to the base, and the complete returned accumulator. -/
def Local (K c d a r : ℕ) : Prop :=
  Box K c d a r ∧ c*(c-1) ≤ K^2 ∧ a%d*c+r%d ≤ 2*K^2 ∧
  a/d*(c*(c-1)/2) + r/d*c ≤ 2*K^3 ∧ (fastWithCalls c d a r).1 ≤ 2*K^3

theorem Box.local_cost (h : Box K c d a r) : Local K c d a r := by
  have large := h.large
  have kk : K ≤ K*K := by simpa using Nat.mul_le_mul_left K (show 1 ≤ K by omega)
  have tri := Nat.mul_le_mul h.count ((Nat.sub_le c 1).trans h.count)
  have term := Nat.mul_le_mul ((Nat.div_le_self a d).trans h.slope)
    ((Nat.div_le_self _ 2).trans tri)
  have off := Nat.mul_le_mul ((Nat.div_le_self r d).trans h.offset) (h.count.trans kk)
  have slope := Nat.mul_le_mul ((Nat.mod_lt a h.pos).le.trans h.divisor) h.count
  have rest := (Nat.mod_lt r h.pos).le.trans h.divisor
  refine ⟨h,by simpa only [sq] using tri,?_,?_,?_⟩
  · rw [sq]
    omega
  · exact (Nat.add_le_add term off).trans (by ring_nf; exact le_rfl)
  · rw [fastWithCalls_correct _ _ _ _ h.pos]
    exact floor_le h

/-- Each prefix uses two Euclidean sums and each interval uses two
    prefixes. The arithmetic ceiling holds down the entire recursion. -/
def FloorCost (K bits c d a r : ℕ) : Prop :=
  (fastWithCalls c d a r).1 = fastFloorSum c d a r ∧
  (fastWithCalls c d a r).2 ≤ 2*bits ∧
  ∀ i m s t, Descendant c d a r i m s t → Local K i m s t

theorem floor_cost (h : Box K c d a r) {bits : ℕ} (fits : d < 2^bits) :
    FloorCost K bits c d a r := by
  refine ⟨?_,Nat.le_of_lt_succ (fastWithCalls_bit_bound bits c d a r h.pos fits),?_⟩
  · rw [fastWithCalls_eq]
  · exact fun _ _ _ _ path => (h.descendant path).local_cost

/-- K bounds all four inputs to the floor sums. The smaller bit width
    bounds the divisors and the initial bisection span. -/
structure Profile (K bits n b : ℕ) : Prop where
  large : 2^72 ≤ b
  wide : 16*b ≤ n
  upper : n < 65536*b
  room : 8388608*b ≤ K
  span : 3*b < 2^bits

variable {bits l u n b i : ℕ}

def Domain (l u b : ℕ) := 2*b ≤ l ∧ l ≤ u ∧ u < 3*b

def PrefixCost (K bits l u n b j : ℕ) : Prop :=
  FloorCost K bits j l n (3*b-1) ∧ FloorCost K bits j u n (2*b+u-1) ∧
  fastFloorSum j l n (3*b-1) + j ≤ 3*K^3 ∧ fastPrefixPairCount l u n b j ≤ 3*K^3

theorem prefix_costs (h : Profile K bits n b) (dom : Domain l u b)
    {j : ℕ} (size : j ≤ K) : PrefixCost K bits l u n b j := by
  obtain ⟨large,wide,upper,room,span⟩ := h
  obtain ⟨_,_,_⟩ := dom
  have left : Box K j l n (3*b-1) := ⟨by omega,size,by omega,by omega,by omega,by omega⟩
  have right : Box K j u n (2*b+u-1) := ⟨by omega,size,by omega,by omega,by omega,by omega⟩
  have extra : K ≤ K^3 := by
    simpa using Nat.pow_le_pow_right (n := K) (by omega) (show 1 ≤ 3 by decide)
  have add : fastFloorSum j l n (3*b-1)+j ≤ 3*K^3 := by
    rw [fastFloorSum_correct _ _ _ _ left.pos]
    have sum := floor_le left
    omega
  exact ⟨floor_cost left (by omega),floor_cost right (by omega),add,(Nat.sub_le _ _).trans add⟩

/-- All four Euclidean chains in a range count, even for an empty range. -/
def frames (l u n b first stop : ℕ) : ℕ :=
  (fastWithCalls stop l n (3*b-1)).2 + (fastWithCalls stop u n (2*b+u-1)).2 +
  (fastWithCalls first l n (3*b-1)).2 + (fastWithCalls first u n (2*b+u-1)).2

theorem range_cost (h : Profile K bits n b) (dom : Domain l u b)
    {j k : ℕ} (first : j ≤ K) (stop : k ≤ K) :
    PrefixCost K bits l u n b j ∧ PrefixCost K bits l u n b k ∧
    fastPairCountBetween l u n b j k ≤ 3*K^3 ∧ frames l u n b j k ≤ 8*bits := by
  have a := prefix_costs h dom first
  have z := prefix_costs h dom stop
  refine ⟨a,z,(Nat.sub_le _ _).trans z.2.2.2,?_⟩
  have f1 := a.1.2.1
  have f2 := a.2.1.2.1
  have f3 := z.1.2.1
  have f4 := z.2.1.2.1
  unfold frames
  omega

/-- A certificate for a whole input interval of a selection. Every
    recursive subrange lies in it. The direct prefix and bisection
    tail have the same first index as the counted reference. -/
def SpanCost (K bits l u n b i : ℕ) : Prop :=
  let pos := findFirstWithCalls l u n b i (i+3*b)
  i+3*b ≤ K ∧ i ≤ pos.1 ∧ pos.1 < i+3*b ∧
  hybridFirst l u n b i (i+3*b) = pos.1 ∧
  pos.2 ≤ bits+1 ∧ (findFirstWithCalls l u n b (i+8) (i+3*b)).2 ≤ bits+1 ∧
  (∀ j k, i ≤ j → j ≤ k → k ≤ i+3*b →
    PrefixCost K bits l u n b j ∧ PrefixCost K bits l u n b k ∧
    fastPairCountBetween l u n b j k ≤ 3*K^3 ∧ frames l u n b j k ≤ 8*bits)

theorem span_cost (h : Profile K bits n b) (dom : Domain l u b)
    (size : i+3*b ≤ K) : SpanCost K bits l u n b i := by
  have large := h.large
  have wide := h.wide
  have span := h.span
  have hit := three_b_range_has_positive_count l u n b i (by omega) (by omega) dom
  have ord := find_first_nonempty_spec l u n b i (i+3*b) (by omega) dom (by omega) hit
  have same := hybrid_first_eq_fast l u n b i (i+3*b) (by omega) dom (by omega) hit
  unfold SpanCost
  dsimp only
  rw [find_first_with_calls_value]
  exact ⟨size,ord.1,ord.2.1,same,find_first_with_calls_bound _ _ _ _ _ _ _ (by omega),
    find_first_with_calls_bound _ _ _ _ _ _ _ (by omega),
    fun _ _ _ jk high => range_cost h dom (jk.trans (high.trans size)) (high.trans size)⟩

/-- Exact number of range predicates and Euclidean frames along one
    bisection. The unit and empty cases evaluate no range predicates,
    although the existing depth counter includes the leaf. -/
inductive Tree (l u n b : ℕ) : ℕ → ℕ → ℕ → ℕ → Prop
  | leaf {j k : ℕ} (tiny : k ≤ j+1) : Tree l u n b j k 0 0
  | branch {j k x y t work : ℕ} (gap : j+1 < k)
      (part : if fastPairCountBetween l u n b j (midpoint j k) = 0 then
          x = midpoint j k ∧ y = k else x = j ∧ y = midpoint j k)
      (tail : Tree l u n b x y t work) :
      Tree l u n b j k (t+1) (frames l u n b j (midpoint j k)+work)

theorem measured_tree (h : Profile K bits n b) (dom : Domain l u b)
    (j k : ℕ) (ord : j ≤ k) (high : k ≤ K) :
    ∃ t work, Tree l u n b j k t work ∧
      (findFirstWithCalls l u n b j k).2 = t+1 ∧ work ≤ t*(8*bits) := by
  generalize eq : k-j = delta
  induction delta using Nat.strongRecOn generalizing j k with
  | ind delta ih =>
    rw [findFirstWithCalls]
    by_cases empty : k ≤ j
    · simp only [dite_eq_left empty]
      exact ⟨0,0,.leaf (by omega),rfl,by omega⟩
    by_cases unit : k = j+1
    · simp only [dite_eq_right empty,dite_eq_left unit]
      exact ⟨0,0,.leaf unit.le,rfl,by omega⟩
    have gap : j+1 < k := by omega
    obtain ⟨lo,hi⟩ := midpoint_between j k gap
    have frame := (range_cost h dom (ord.trans high) (hi.le.trans high)).2.2.2
    by_cases test : fastPairCountBetween l u n b j (midpoint j k) = 0
    · obtain ⟨t,w,tree,depth,price⟩ := ih (k-midpoint j k) (by omega)
        (midpoint j k) k hi.le high rfl
      refine ⟨t+1,_,.branch gap (by simp [test]) tree,?_,?_⟩
      · simp only [dite_eq_right empty,dite_eq_right unit,ite_eq_left test,depth]
      · rw [Nat.succ_mul,Nat.add_comm]
        exact Nat.add_le_add price frame
    · obtain ⟨t,w,tree,depth,price⟩ := ih (midpoint j k-j) (by omega)
        j (midpoint j k) lo.le (hi.le.trans high) rfl
      refine ⟨t+1,_,.branch gap (by simp [test]) tree,?_,?_⟩
      · simp only [dite_eq_right empty,dite_eq_right unit,ite_eq_right test,depth]
      · rw [Nat.succ_mul,Nat.add_comm]
        exact Nat.add_le_add price frame

/-- Cost of the bisection portion of the eight-window hybrid. Direct
    prefix comparisons are counted separately from Euclidean frames. -/
def HybridCost (l u n b i work : ℕ) : Prop :=
  match scanNonempty l u n b i 8 with
  | some _ => work = 0
  | none => ∃ t, Tree l u n b (i+8) (i+3*b) t work ∧
      (findFirstWithCalls l u n b (i+8) (i+3*b)).2 = t+1

theorem hybrid_frames (h : Profile K bits n b) (dom : Domain l u b)
    {i : ℕ} (cost : SpanCost K bits l u n b i) :
    ∃ work, HybridCost l u n b i work ∧ work ≤ bits*(8*bits) := by
  unfold HybridCost
  cases scanNonempty l u n b i 8 with
  | some _ => exact ⟨0,rfl,Nat.zero_le _⟩
  | none =>
    have large := h.large
    obtain ⟨t,work,tree,eq,le⟩ := measured_tree h dom (i+8) (i+3*b) (by omega) cost.1
    have lim := cost.2.2.2.2.2.1
    rw [eq] at lim
    exact ⟨work,⟨t,tree,eq⟩,le.trans (Nat.mul_le_mul_right _ (by omega))⟩

theorem group_frames (h : Profile K bits n b) (dom : Domain l u b)
    {seq : List ℕ} (all : ∀ i ∈ seq, SpanCost K bits l u n b i) :
    ∃ bill, List.Forall₂ (HybridCost l u n b) seq bill ∧
      bill.sum ≤ seq.length*(bits*(8*bits)) := by
  induction seq with
  | nil => exact ⟨[],.nil,by simp⟩
  | cons i seq ih =>
    obtain ⟨cost,paid,lim⟩ := hybrid_frames h dom (all i (by simp))
    obtain ⟨bill,tail,le⟩ := ih (fun j hj => all j (by simp [hj]))
    refine ⟨cost::bill,.cons paid tail,?_⟩
    rw [List.sum_cons,List.length_cons,Nat.succ_mul,Nat.add_comm cost]
    exact Nat.add_le_add le lim

/- The nonempty windows charged by the mathematical recursion. The
    terminal node includes an unsuccessful scan consuming the balance. -/
variable (f : ℤ → Bool)

def chosen (l u n b i : ℕ) := (findFirstWithCalls l u n b i (i+3*b)).1

def measured (l u n b i k : ℕ) : Scan :=
  let v := window (l,u) n b (chosen l u n b i)
  scan f v.first v.last k

inductive Segments (l u n b : ℕ) : ℕ → ℕ → List ℕ → Prop
  | empty (i : ℕ) : Segments l u n b i 0 []
  | last (i k : ℕ) (final : (measured f l u n b i (k+1)).answer ≠ none ∨
      k+1 ≤ (measured f l u n b i (k+1)).calls) : Segments l u n b i (k+1) [i]
  | more (i k : ℕ) {tail : List ℕ} (miss : (measured f l u n b i (k+1)).answer = none)
      (paid : 0 < (measured f l u n b i (k+1)).calls)
      (left : (measured f l u n b i (k+1)).calls < k+1)
      (later : Segments l u n b (chosen l u n b i + 1)
        (k+1-(measured f l u n b i (k+1)).calls) tail) :
      Segments l u n b i (k+1) (i::tail)

theorem all_segments (h : Profile K bits n b) (dom : Domain l u b)
    (i fuel : ℕ) (fits : i+3*b*fuel ≤ K) :
    ∃ seq, Segments f l u n b i fuel seq ∧
      seq.length ≤ (compactSearch f l u n b i fuel).calls ∧
      ∀ j ∈ seq, SpanCost K bits l u n b j := by
  induction fuel using Nat.strongRecOn generalizing i with
  | ind fuel ih =>
    cases fuel with
    | zero => exact ⟨[],.empty _,Nat.zero_le _,by simp⟩
    | succ k =>
      rw [Nat.mul_succ] at fits
      have cert := span_cost h dom (show i + 3*b ≤ K by omega)
      have bound : chosen l u n b i < i+3*b := cert.2.2.1
      have large := h.large
      have wide := h.wide
      have first := (source_seek_logarithmic_count_calls l u n b i
        (by omega) (by omega) dom).1
      let v := window ((l:ℤ), (u:ℤ)) n b (chosen l u n b i)
      have occupied : v.first ≤ v.last := (found_shape _ _ _ _ _ _ first).2.1
      let obs := measured f l u n b i (k+1)
      have paid : 0 < obs.calls := nonempty_consumes f _ _ _ occupied (by omega)
      have once : ∀ j ∈ [i], SpanCost K bits l u n b j := by simpa using cert
      cases answer : obs.answer with
      | some x =>
        refine ⟨[i],.last _ _ (.inl (by change obs.answer ≠ none; rw [answer]; simp)),?_,once⟩
        rw [compactSearch]
        dsimp only [obs,measured,chosen] at answer paid
        simp only [answer,List.length_singleton]
        exact paid
      | none =>
        by_cases left : obs.calls < k+1
        · have shorter : k+1-obs.calls ≤ k := by omega
          have scale := Nat.mul_le_mul_left (3*b) shorter
          obtain ⟨seq,path,len,all⟩ := ih (k+1-obs.calls) (by omega)
            (chosen l u n b i+1) (by omega)
          refine ⟨i::seq,.more _ _ answer paid left path,?_,?_⟩
          · rw [compactSearch]
            dsimp only [obs,measured,chosen] at answer paid left len
            simp only [answer,dite_eq_left left,dite_eq_left paid,List.length_cons]
            omega
          · intro j hj
            rcases List.mem_cons.mp hj with rfl | rest
            · exact cert
            · exact all j rest
        · refine ⟨[i],.last _ _ (.inr (le_of_not_gt left)),?_,once⟩
          rw [compactSearch]
          dsimp only [obs,measured,chosen] at answer paid left
          simp only [answer,dite_eq_right left,List.length_singleton]
          exact paid

theorem Profile.parameters (h : Profile K bits n b) : Parameters n b := by
  obtain ⟨_,_,_,_,_⟩ := h
  constructor <;> omega

/-- The ceiling in the initial index is bounded before any division.
    Each later window spends at least one unit of the same budget. -/
theorem first_fits (h : Profile K bits n b) {u s : ℤ} {fuel : ℕ}
    (upper : u < 3*(b:ℤ)) (pos : 0 < s) (scale : s < 8*(b:ℤ))
    (lim : fuel ≤ 2000000) :
    (ceilDiv (2*(u*s-2*b)) n).toNat + 3*b*fuel ≤ K := by
  obtain ⟨large,wide,_,room,_⟩ := h
  have pn : 0 < (n:ℤ) := by omega
  have top := Int.mul_le_mul_of_nonneg_right upper.le pos.le
  have sc := Int.mul_le_mul_of_nonneg_left scale.le (show 0 ≤ 3*(b:ℤ) by omega)
  have w := Int.mul_le_mul_of_nonneg_left (show 16*(b:ℤ) ≤ n by omega)
    (show 0 ≤ 3*(b:ℤ) by omega)
  have cross : -(3*(b:ℤ))*(n:ℤ) ≤ -(2*(u*s-2*b)) := by
    linarith only [top,sc,w,show 0 ≤ (b:ℤ) by omega]
  have div := (Int.le_ediv_iff_mul_le pn).mpr cross
  have bound := Nat.mul_le_mul_left (3*b) lim
  unfold ceilDiv
  omega

/-- The count is zero unless a state really selects the singleton branch.
    Otherwise the exact segment witness includes the last window. -/
def Selected (K bits n b : ℕ) (st : State) (fuel windows work : ℕ) : Prop :=
  match st.previous,st.intervals with
  | some s,[p] =>
    let i := (ceilDiv (2*(p.2*s-2*b)) n).toNat
    ∃ seq bill, Segments f p.1.toNat p.2.toNat n b i fuel seq ∧
      List.Forall₂ (HybridCost p.1.toNat p.2.toNat n b) seq bill ∧
      windows = seq.length ∧ work = bill.sum ∧
      ∀ j ∈ seq, SpanCost K bits p.1.toNat p.2.toNat n b j
  | _,_ => windows = 0 ∧ work = 0

def Choice (K bits n b : ℕ) (st : State) (fuel windows work : ℕ) : Prop :=
  let v := compactChoose f n b st fuel
  let r := choose f n b st fuel
  v.answer = r.answer ∧ v.calls = r.calls ∧ Selected f K bits n b st fuel windows work ∧
  windows ≤ r.calls ∧ v.rangeCounts ≤ r.calls * (bits+1) ∧ work ≤ windows*(bits*(8*bits))

theorem one_choice (h : Profile K bits n b) {st : State} {used fuel : ℕ}
    (state : Controlled n b used st) (dom : StateDomain b st)
    (limit : used+fuel ≤ 2000000) :
    ∃ windows work, Choice f K bits n b st fuel windows work := by
  have large := h.large
  have wide := h.wide
  have pb : 0 < (b:ℤ) := by omega
  have pn : 0 < (n:ℤ) := by omega
  have agree := compact_choose_answer_calls f n b st fuel pb pn dom
  have price := compact_choose_range_counts_le_calls f n b st fuel pb pn dom
  have bitsFit : (3*b).size ≤ bits := Nat.size_le.mpr h.span
  rw [Int.toNat_natCast,agree.2] at price
  have paid := price.trans (Nat.mul_le_mul_left _ (Nat.succ_le_succ bitsFit))
  have zero (easy : Selected f K bits n b st fuel 0 0) :
      ∃ windows work, Choice f K bits n b st fuel windows work :=
    ⟨0,0,agree.1,agree.2,easy,Nat.zero_le _,paid,Nat.zero_le _⟩
  cases prev : st.previous with
  | none => exact zero (by simp [Selected,prev])
  | some s =>
    cases parts : st.intervals with
    | nil => exact zero (by simp [Selected,prev,parts])
    | cons p tail =>
      cases tail with
      | cons q more => exact zero (by simp [Selected,prev,parts])
      | nil =>
        have ps := dom.2 s prev
        have sc := (state.prior s prev).1
        obtain ⟨lo,ord,high⟩ := dom.1 p (by simp [parts])
        have d : Domain p.1.toNat p.2.toNat b := by unfold Domain; omega
        have first := first_fits h high ps (show s < 8*(b:ℤ) by omega) (show fuel ≤ 2000000 by omega)
        obtain ⟨seq,segments,le,all⟩ := all_segments f h d _ _ first
        obtain ⟨bill,matched,cap⟩ := group_frames h d all
        refine ⟨seq.length,bill.sum,agree.1,agree.2,?_,?_,paid,cap⟩
        · simp only [Selected,prev,parts]
          exact ⟨seq,bill,segments,matched,rfl,rfl,all⟩
        · rw [← agree.2]
          simpa only [compactChoose,prev,parts,Int.toNat_natCast] using le

/-- Logical cost evidence for the public controller. A terminal selection
    still contributes its measured ranges and windows. It need not add a
    row to the successful refinement history. -/
inductive Visits (K bits n b : ℕ) : State → ℕ → ℕ → ℕ → ℕ → ℕ → Prop
  | done {st : State} {fuel : ℕ}
      (stop : readout st.intervals ≠ none ∨ intervalTotal st.intervals ≤ 3 ∨ fuel = 0) :
      Visits K bits n b st fuel 0 0 0 0
  | final {st : State} {k w z : ℕ}
      (openList : readout st.intervals = none) (large : 3 < intervalTotal st.intervals)
      (proof : Choice f K bits n b st (k+1) w z)
      (stops : ∀ t, (choose f n b st (k+1)).answer = some t → t ≤ 0) :
      Visits K bits n b st (k+1) 1 w (compactChoose f n b st (k+1)).rangeCounts z
  | more {st : State} {k w z a j m v : ℕ} {t : ℤ}
      (openList : readout st.intervals = none) (large : 3 < intervalTotal st.intervals)
      (proof : Choice f K bits n b st (k+1) w z)
      (hit : (choose f n b st (k+1)).answer = some t) (positive : 0 < t)
      (later : Visits K bits n b
        (nextState st (selectedStep n b st (choose f n b st (k+1)) t))
        (k+1-(choose f n b st (k+1)).calls) a j m v) :
      Visits K bits n b st (k+1) (a+1) (w+j) ((compactChoose f n b st (k+1)).rangeCounts+m) (z+v)

def Account (K bits n e x b : ℕ) (st : State) (fuel : ℕ) : Prop :=
  let calls := (runPublic f n e x b st fuel).calls
  ∃ attempts windows ranges work, Visits f K bits n b st fuel attempts windows ranges work ∧
    attempts ≤ calls+1 ∧ windows ≤ calls ∧ ranges ≤ calls*(bits+1) ∧ work ≤ windows*(bits*(8*bits))

private theorem stopped {st : State} {fuel e x : ℕ}
    (stop : readout st.intervals ≠ none ∨ intervalTotal st.intervals ≤ 3 ∨ fuel = 0) :
    Account f K bits n e x b st fuel :=
  ⟨0,0,0,0,.done stop,Nat.zero_le _,Nat.zero_le _,Nat.zero_le _,Nat.zero_le _⟩

theorem account (h : Profile K bits n b) (e x : ℕ) (st : State) (used fuel : ℕ)
    (state : Controlled n b used st) (dom : StateDomain b st)
    (limit : used+fuel ≤ 2000000) : Account f K bits n e x b st fuel := by
  induction fuel using Nat.strongRecOn generalizing st used with
  | ind fuel ih =>
    cases read : readout st.intervals with
    | some value => exact stopped f (Or.inl (by rw [read]; simp))
    | none =>
      by_cases small : intervalTotal st.intervals ≤ 3
      · exact stopped f (Or.inr (Or.inl small))
      cases fuel with
      | zero => exact stopped f (Or.inr (Or.inr rfl))
      | succ k =>
        have large := lt_of_not_ge small
        obtain ⟨w,z,cert⟩ := one_choice f h state dom limit
        let r := choose f n b st (k+1)
        let v := compactChoose f n b st (k+1)
        have win : w ≤ r.calls := cert.2.2.2.1
        have ranges : v.rangeCounts ≤ r.calls*(bits+1) := cert.2.2.2.2.1
        have framesBound := cert.2.2.2.2.2
        have spec := choose_spec f n b st (k+1)
        have endCost (stops : ∀ t, r.answer = some t → t ≤ 0) :
            Visits f K bits n b st (k+1) 1 w v.rangeCounts z :=
          .final read large cert stops
        unfold Account
        rw [runPublic.eq_def]
        simp only [read,small,↓reduceIte]
        cases found : (choose f n b st (k+1)).answer with
        | none =>
          simp only
          have last := endCost (by intro t ht; rw [show r.answer = none from found] at ht; contradiction)
          exact ⟨1,w,v.rangeCounts,z,last,Nat.succ_le_succ (Nat.zero_le _),win,ranges,framesBound⟩
        | some t =>
          by_cases pos : 0 < t
          · obtain ⟨shape,_,more⟩ := spec.2.2.2 t found
            have paid : 0 < r.calls := more
            have fit : r.calls ≤ k+1 := spec.1
            let a := selectedStep n b st r t
            let next := nextState st a
            have eq : (a.bands.map bandQueries).sum = r.calls := spec.2.2.1
            have lim : used+(a.bands.map bandQueries).sum ≤ 2^31 := by omega
            have control := (advance h.parameters state a (readout_none _ read)
              pos shape spec.2.1 rfl lim).2
            rw [eq] at control
            have nextDom := selected_step_domain n b st r t dom pos
            obtain ⟨i,j,m,y,tail,depth,windows,bill,effort⟩ :=
              ih (k+1-r.calls) (by omega) next (used+r.calls) control nextDom (by omega)
            let later := runPublic f n e x b next (k+1-r.calls)
            change i ≤ later.calls+1 at depth
            change j ≤ later.calls at windows
            change m ≤ later.calls*(bits+1) at bill
            simp only [dite_eq_left pos,dite_eq_left more]
            refine ⟨i+1,w+j,v.rangeCounts+m,z+y,.more read large cert found pos tail,?_,?_,?_,?_⟩
            · change i+1 ≤ r.calls+later.calls+1
              omega
            · exact Nat.add_le_add win windows
            · change v.rangeCounts+m ≤ (r.calls+later.calls)*(bits+1)
              rw [Nat.add_mul]
              exact Nat.add_le_add ranges bill
            · rw [Nat.add_mul]
              exact Nat.add_le_add framesBound effort
          · simp only [dite_eq_right pos]
            have last := endCost (by
              intro y hy
              have same : t = y := Option.some.inj (found.symm.trans hy)
              omega)
            exact ⟨1,w,v.rangeCounts,z,last,Nat.succ_le_succ (Nat.zero_le _),win,ranges,framesBound⟩

/-- The factor 3 also covers the extra summand in a prefix difference.
    The sign bit, object representation and machine allocator are separate. -/
theorem magnitude (v : ℕ) : 3*((2:ℕ)^v)^3 < 2^(3*v+2) := by
  rw [pow_add,Nat.mul_comm 3 v,pow_mul]
  have pos : 0 < ((2:ℕ)^v)^3 := by positivity
  omega

/-- One simultaneous result for the visible mathematical run. The two
    range counts describe alternative evaluations of the same windows.
    The reference depth includes its leaves. The Euclidean frame count
    charges only the hybrid's bisection tails. -/
def Phase (n e x b initial budget bits v cap : ℕ) : Prop :=
  let st := initialState b initial
  let r := runPublic f n e x b st budget
  Bounded f n e x b initial budget 185 370000000 ∧
  3*((2:ℕ)^v)^3 < 2^(3*v+2) ∧
  ∃ attempts windows ranges work,
    Visits f (2^v) bits n b st budget attempts windows ranges work ∧
    attempts ≤ r.calls+1 ∧ windows ≤ r.calls ∧ 8*windows ≤ 8*budget ∧
    ranges ≤ r.calls*(bits+1) ∧ work ≤ windows*(bits*(8*bits)) ∧ work ≤ cap

theorem phase {v : ℕ} (h : Profile (2^v) bits n b) (full : 32768*b ≤ n)
    (e x initial budget cap : ℕ) (limit : budget ≤ 2000000)
    (room : budget*(bits*(8*bits)) ≤ cap) :
    Phase f n e x b initial budget bits v cap := by
  have large := h.large
  have bound := full_width_cost f n e x h.parameters (by omega) initial budget limit
  have ctl := initial_control h.parameters initial
  have dom := initial_state_domain b initial (by omega)
  obtain ⟨i,j,m,w,visits,attempts,windows,ranges,bill⟩ :=
    account f h e x (initialState b initial) 0 budget ctl dom (by omega)
  have size := windows.trans bound.1
  exact ⟨bound,magnitude _,i,j,m,w,visits,attempts,windows,Nat.mul_le_mul_left _ size,
    ranges,bill,bill.trans ((Nat.mul_le_mul_right _ size).trans room)⟩

theorem phase256 (n e x : ℕ) (width : 2^255 ≤ n ∧ n < 2^256)
    (initial budget : ℕ) (limit : budget ≤ 2000000) :
    Phase f n e x (2^240) initial budget 242 263 937024000000 :=
  phase f (by constructor <;> omega) (by omega) e x initial budget _ limit (by omega)

theorem phase768 (n e x : ℕ) (width : 2^767 ≤ n ∧ n < 2^768)
    (initial budget : ℕ) (limit : budget ≤ 2000000) :
    Phase f n e x (2^752) initial budget 754 775 9096256000000 :=
  phase f (by constructor <;> omega) (by omega) e x initial budget _ limit (by omega)

#print axioms smaller_count
#print axioms Box.tail
#print axioms Box.descendant
#print axioms Box.local_cost
#print axioms floor_cost
#print axioms prefix_costs
#print axioms range_cost
#print axioms span_cost
#print axioms measured_tree
#print axioms hybrid_frames
#print axioms group_frames
#print axioms all_segments
#print axioms Profile.parameters
#print axioms first_fits
#print axioms one_choice
#print axioms account
#print axioms magnitude
#print axioms phase
#print axioms phase256
#print axioms phase768

end Cryptopals.IntervalArithmetic
