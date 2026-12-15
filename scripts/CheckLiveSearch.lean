import CheckLiveBank

/-! Compact control state for sequential scans and quotient bisection.
    The bounds include the cursor immediately following a miss, both
    possible halves at a split, and all four floor-sum arguments. -/

set_option autoImplicit false

namespace Cryptopals.LiveSearch

open IntervalArithmetic IntervalVisits IntervalPrimitives LiveBank
open PaddingIntervals PaddingSourceSeek PaddingSourceScan
open PaddingFastQuotientWindow47 PaddingFastQuotientDepth47
open PaddingFastQuotientCertificate47 PaddingFastSourceSingle47
open PaddingFloorSumEuclid47

variable {n b d v bits len l u i j k fuel t : ℕ}

/-- A scan needs its starting point, current position, endpoint, count
    already spent, and the original and residual quota. -/
def scanRow (x y : ℤ) (fuel t : ℕ) : List ℤ :=
  [x,y,x+t,x+t+1,fuel,t,↑(fuel-t)]

theorem scan_row (h : Size n b d v bits len)
    {x y : ℤ} (first : 0 ≤ x) (last : -1 ≤ y)
    (start : x ≤ (((2^v)*(2^v)+2^v : ℕ) : ℤ))
    (stop : y ≤ (((2^v)*(2^v)+2^v : ℕ) : ℤ))
    (quota : fuel ≤ 2000000) (state : t ≤ fuel) : Row v (scanRow x y fuel t) := by
  have room := h.scan
  refine ⟨by simp [scanRow],?_⟩
  intro z hz
  simp only [scanRow,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> omega

theorem linear_rows (h : Size n b d v bits len)
    {s : ℤ} (pos : 0 < s) (scale : s < 8*(b:ℤ))
    (quota : fuel ≤ 2000000) (state : t ≤ fuel) :
    let first := ceilDiv n (3*b)
    Row v (scanRow first (first+fuel-1) fuel t) ∧
    Row v (scanRow (s+1) (s+1+fuel-1) fuel t) := by
  obtain ⟨lo,hi,next,stop⟩ := linear_endpoints h.shape quota pos scale
  dsimp only
  constructor <;> apply scan_row h _ _ _ _ quota state <;> omega

/-- All direct and selected windows. The cursor q+1 is retained when
    another range is needed. -/
def bandRow (l u n b i q : ℕ) : List ℤ :=
  let z := window ((l:ℤ),u) n b q
  [l,u,n,b,i,↑(i+8),↑(i+3*b),q,↑(q+1),↑(n*q),↑(2*b+u-1),↑(3*b-1),
    ↑(n*q+(2*b+u-1)),↑(n*q+(3*b-1)),z.first,z.last,z.last+1]

theorem band_row (h : Size n b d v bits len) (dom : Domain l u b)
    (room : i+3*b ≤ 2^v) {q : ℕ} (position : q ≤ 2^v) :
    Row v (bandRow l u n b i q) ∧
    ∀ fuel ≤ 2000000, ∀ t ≤ fuel,
      let z := window ((l:ℤ),u) n b q
      Row v (scanRow z.first z.last fuel t) := by
  obtain ⟨low,high,p1,p2,q1,q2⟩ := scan_endpoints h.shape dom position
  have size := h.scan
  have big := h.shape.large
  have small := h.shape.upper
  have inside := h.shape.room
  obtain ⟨_,_,_⟩ := dom
  constructor
  · refine ⟨by simp [bandRow],?_⟩
    intro z hz
    simp only [bandRow,List.mem_cons,List.not_mem_nil,or_false] at hz
    rcases hz with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> omega
  · intro fuel limit t step
    exact scan_row h p1 (by omega) p2 (by omega) limit step

/-- Each left sum and its offset can survive the matching right-hand
    floor evaluation. The active evaluation uses the arithmetic image. -/
def splitRow (l u n b j k t : ℕ) : List ℤ :=
  let mid := midpoint j k
  [j,k,↑(k-j),↑((k-j)/2),mid,t,↑(t+1),
    ↑(fastFloorSum j l n (3*b-1)),↑(fastFloorSum j l n (3*b-1)+j),
    ↑(fastFloorSum mid l n (3*b-1)),↑(fastFloorSum mid l n (3*b-1)+mid),
    ↑(fastPrefixPairCount l u n b j),↑(fastPrefixPairCount l u n b mid),
    ↑(fastPairCountBetween l u n b j mid)]

def Inputs (n b d v l u j : ℕ) :=
  Box (2^v) j l n (3*b-1) ∧ l < 2^d ∧ Box (2^v) j u n (2*b+u-1) ∧ u < 2^d

theorem floor_inputs (h : Size n b d v bits len) (dom : Domain l u b) (atIndex : j ≤ 2^v) :
    Inputs n b d v l u j := by
  have big := h.shape.large
  have small := h.shape.upper
  have inside := h.shape.room
  have digits := h.shape.span
  obtain ⟨_,_,_⟩ := dom
  exact ⟨⟨by omega,atIndex,by omega,by omega,by omega,by omega⟩,by omega,
    ⟨by omega,atIndex,by omega,by omega,by omega,by omega⟩,by omega⟩

theorem split_row (h : Size n b d v bits len) (dom : Domain l u b)
    (ord : j ≤ k) (upper : k ≤ 2^v) (depth : t ≤ d+1) :
    Row v (splitRow l u n b j k t) ∧ Inputs n b d v l u j ∧
      Inputs n b d v l u (midpoint j k) := by
  have middle : midpoint j k ≤ 2^v := by unfold midpoint; omega
  have lo := ord.trans upper
  obtain ⟨a,bnd,diff,_⟩ := range_cost h.shape dom lo middle
  have one := a.2.2.2
  have two := bnd.2.2.2
  have left := a.2.2.1
  have right := bnd.2.2.1
  have bound : 3*(2^v)^3 < limit v := magnitude v
  have start := h.head.2.2.2.2.1
  have cursors := h.cursors
  refine ⟨⟨by simp [splitRow],?_⟩,floor_inputs h dom lo,floor_inputs h dom middle⟩
  intro z hz
  simp only [splitRow,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> omega

/-- Bounds for all descendants, including the endpoint returned at a
    leaf. The counter is the number of pending additions of one. -/
def TreeRoom (l u n b d v : ℕ) : ℕ → ℕ → ℕ → Prop
  | j,k,0 => Row v (splitRow l u n b j k 0)
  | j,k,t+1 => Row v (splitRow l u n b j k (t+1)) ∧
      Inputs n b d v l u j ∧ Inputs n b d v l u (midpoint j k) ∧
      (if fastPairCountBetween l u n b j (midpoint j k) = 0 then
        TreeRoom l u n b d v (midpoint j k) k t
       else TreeRoom l u n b d v j (midpoint j k) t)

theorem tree_room (h : Size n b d v bits len) (dom : Domain l u b)
    {work : ℕ} (tree : Tree l u n b j k t work)
    (ord : j ≤ k) (upper : k ≤ 2^v) (depth : t ≤ d+1) :
    TreeRoom l u n b d v j k t := by
  induction tree with
  | leaf => exact (split_row h dom ord upper depth).1
  | @branch j k x y t work gap part tail ih =>
    obtain ⟨row,left,right⟩ := split_row h dom ord upper depth
    obtain ⟨lo,hi⟩ := midpoint_between j k gap
    rw [TreeRoom]
    refine ⟨row,left,right,?_⟩
    split at part <;> rename_i cond
    · rw [ite_eq_left cond,← part.1,← part.2]
      exact ih (by omega) (by omega) (by omega)
    · rw [ite_eq_right cond,← part.2,← part.1]
      exact ih (by omega) (by omega) (by omega)

/-- Every visited span admits both a direct prefix and the residual
    bisection. The actual choice may end before either is fully used. -/
def WindowRoom (l u n b d v i : ℕ) :=
  (∀ q, i ≤ q → q < i+3*b →
    Row v (bandRow l u n b i q) ∧
    ∀ fuel ≤ 2000000, ∀ t ≤ fuel,
      let z := window ((l:ℤ),u) n b q
      Row v (scanRow z.first z.last fuel t)) ∧
  (∀ offset ≤ 8, ∃ t work,
    Tree l u n b (i+offset) (i+3*b) t work ∧
    TreeRoom l u n b d v (i+offset) (i+3*b) t ∧ t ≤ d) ∧
  i ≤ chosen l u n b i ∧ chosen l u n b i < i+3*b

theorem window_room (h : Size n b d v bits len) (dom : Domain l u b)
    (span : SpanCost (2^v) d l u n b i) : WindowRoom l u n b d v i := by
  have large := h.shape.large
  have last : i+3*b ≤ 2^v := span.1
  refine ⟨fun q _ high => band_row h dom last (by omega),?_,span.2.1,span.2.2.1⟩
  intro offset bound
  have ord : i+offset ≤ i+3*b := by omega
  obtain ⟨t,work,tree,_,_⟩ := measured_tree h.shape dom (i+offset) (i+3*b) ord last
  have width := h.shape.span
  have depth : t ≤ d := splits_le tree (by omega)
  exact ⟨t,work,tree,tree_room h dom tree ord last (by omega),depth⟩

theorem all_windows (h : Size n b d v bits len) (f : ℤ → Bool)
    (dom : Domain l u b) {s : ℤ} (pos : 0 < s) (scale : s < 8*(b:ℤ))
    (quota : fuel ≤ 2000000) :
    let first := (ceilDiv (2*((u:ℤ)*s-2*b)) n).toNat
    ∃ seq, Segments f l u n b first fuel seq ∧
      seq.length ≤ (compactSearch f l u n b first fuel).calls ∧
      ∀ a ∈ seq, WindowRoom l u n b d v a := by
  have high := dom.2.2
  have room := first_fits h.shape (u := (u : ℤ)) (by omega) pos scale quota
  obtain ⟨seq,steps,num,spans⟩ := all_segments f h.shape dom _ _ room
  exact ⟨seq,steps,num,fun a ha => window_room h dom (spans a ha)⟩

#print axioms scan_row
#print axioms linear_rows
#print axioms band_row
#print axioms floor_inputs
#print axioms split_row
#print axioms tree_room
#print axioms window_room
#print axioms all_windows

end Cryptopals.LiveSearch
