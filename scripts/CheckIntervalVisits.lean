import CheckIntervalPrimitives

/-!
Numerical work outside the floor sums. A separate count of invocations
is kept for the abstract Boolean function. Its internal implementation
is not an arithmetic operation of the interval controller.
-/

set_option autoImplicit false

namespace Cryptopals.IntervalVisits

open PaddingIntervals PaddingSourceScan PaddingSourceSeek PaddingSourceController
open PaddingOracleSourceTrace PaddingPublicEarlyController47
open PaddingFastQuotientWindow47 PaddingFastQuotientDepth47
open PaddingFastQuotientCertificate47 PaddingFastSourceChoice47 PaddingFastSourceSingle47
open IntervalPrimitives IntervalGrowth IntervalArithmetic IntervalBitCost

variable {l u n b i j k d K w : ℕ}

/-- A scan charges the fuel guard, endpoint test, Boolean test, advance,
    decrement and count increment. At most two guards remain on exit. -/
def scanPrice (w : ℕ) (f : ℤ → Bool) (x y : ℤ) : ℕ → ℕ
  | 0 => w
  | t+1 =>
    if x > y then 2*w
    else if f x then 3*w else 6*w + scanPrice w f (x+1) y t

theorem scan_le (w : ℕ) (f : ℤ → Bool) (x y : ℤ) (fuel : ℕ) :
    scanPrice w f x y fuel ≤ 2*w + (scan f x y fuel).calls * (6*w) := by
  induction fuel generalizing x with
  | zero => simp [scanPrice,scan]; omega
  | succ k ih =>
    rw [scanPrice,scan]
    by_cases empty : x > y
    · simp [empty]
    by_cases hit : f x = true
    · simp [empty,hit]; omega
    · have rest := ih (x+1)
      simp only [ite_eq_right empty,ite_eq_right hit]
      rw [Nat.succ_mul (scan f (x+1) y k).calls]
      omega

/-- Count tests by the position of the first match. In particular a miss
    consumes the entire prefix and a match at its start consumes one. -/
def directTests (l u n b first count : ℕ) : ℕ :=
  match scanNonempty l u n b first count with
  | none => count
  | some t => t-first+1

theorem direct_le (l u n b i count : ℕ) : directTests l u n b i count ≤ count := by
  unfold directTests
  cases result : scanNonempty l u n b i count with
  | none => exact le_rfl
  | some t =>
    obtain ⟨_,_,_,_⟩ := scan_some_first l u n b count i t result
    dsimp only
    omega

theorem direct_step (l u n b i count : ℕ) :
    directTests l u n b i (count+1) =
      if quotientLow u n b i ≤ quotientHigh l n b i then 1
      else 1 + directTests l u n b (i+1) count := by
  unfold directTests
  rw [scanNonempty]
  by_cases ok : quotientLow u n b i ≤ quotientHigh l n b i
  · simp [ok]
  · simp only [ite_eq_right ok]
    cases result : scanNonempty l u n b (i+1) count with
    | none => simp [Nat.add_comm]
    | some t =>
      obtain ⟨_,_,_,_⟩ := scan_some_first l u n b count (i+1) t result
      dsimp only
      omega

/-- Nodes are charged only for proper splits, independently of which
    side was taken. The unit leaf has no range predicate. -/
theorem splits_le {t work : ℕ} (tree : Tree l u n b j k t work)
    (span : k-j ≤ 2^d) : t ≤ d := by
  induction tree generalizing d with
  | leaf => exact Nat.zero_le _
  | @branch j k x y t cost gap part tail ih =>
    cases d with
    | zero => simp only [pow_zero] at span; omega
    | succ d =>
      rw [pow_succ,Nat.mul_comm] at span
      obtain ⟨left,right⟩ := midpoint_halves j k (2^d) gap span
      exact Nat.succ_le_succ (ih (by split at part <;> omega))

/-- The two direct endpoints have four products and two divisions.
    Nine linear slots cover five sums or differences, comparison, loop
    test, increment and decrement. The terminal guard is separate. -/
def directSlot (w : ℕ) := fee w 9 4 2

/-- Two prefix differences per split. The offsets use four products.
    Seventeen linear slots include the two guards, successor, midpoint
    arithmetic, offset adjustments, prefix sums, difference and test.
    The midpoint contributes one division. -/
def splitSlot (w : ℕ) := fee w 17 4 1

/-- Charge construction of a signed window, range bounds, branch tests,
    and updating the counters. The two terminal scan guards are included.
    The Euclidean sums themselves have their own separate charge. -/
def windowSlot (w d : ℕ) :=
  8 * directSlot w + d * splitSlot w + fee w 26 4 2

def TailCount (l u n b i work t : ℕ) : Prop :=
  match scanNonempty l u n b i 8 with
  | some _ => work = 0 ∧ t = 0
  | none => Tree l u n b (i+8) (i+3*b) t work

theorem tail_count (h : Profile K d n b) {work : ℕ} (actual : HybridCost l u n b i work) :
    ∃ t, TailCount l u n b i work t ∧ t ≤ d := by
  unfold HybridCost at actual
  unfold TailCount
  cases direct : scanNonempty l u n b i 8 with
  | some t =>
    rw [direct] at actual
    exact ⟨0,⟨actual,rfl⟩,Nat.zero_le _⟩
  | none =>
    rw [direct] at actual
    obtain ⟨t,tree,_⟩ := actual
    have len := h.span
    exact ⟨t,tree,splits_le tree (by omega)⟩

/-- Use the actual number of direct tests, internal nodes and scanned
    calls. The constant portion is a per-window allowance. -/
def localPrice (w l u n b i t scanUnits : ℕ) :=
  directTests l u n b i 8 * directSlot w + t * splitSlot w +
  fee w 24 4 2 + scanUnits

theorem window_le (w : ℕ) (h : Profile K d n b) {work : ℕ}
    (actual : HybridCost l u n b i work)
    (f : ℤ → Bool) (fuel : ℕ) :
    let a := window ((l:ℤ),u) n b (chosen l u n b i)
    ∃ t, TailCount l u n b i work t ∧
      localPrice w l u n b i t (scanPrice w f a.first a.last fuel) ≤
        windowSlot w d + (measured f l u n b i fuel).calls*(6*w) := by
  obtain ⟨t,tree,depth⟩ := tail_count h actual
  let a := window ((l:ℤ),u) n b (chosen l u n b i)
  have prefixBill := Nat.mul_le_mul_right (directSlot w) (direct_le l u n b i 8)
  have splitBill := Nat.mul_le_mul_right (splitSlot w) depth
  have scanBill : scanPrice w f a.first a.last fuel ≤
      2*w + (measured f l u n b i fuel).calls*(6*w) := scan_le _ _ _ _ _
  have feeEq : fee w 26 4 2 = fee w 24 4 2 + 2*w := by unfold fee; ring
  refine ⟨t,tree,?_⟩
  change localPrice w l u n b i t (scanPrice w f a.first a.last fuel) ≤ _
  unfold localPrice windowSlot
  rw [feeEq]
  omega

variable {f : ℤ → Bool}

def scanAt (w : ℕ) (f : ℤ → Bool) (l u n b i fuel : ℕ) :=
  let v := window ((l:ℤ),u) n b (chosen l u n b i)
  scanPrice w f v.first v.last fuel

/-- A price per actual nonempty window. Consume exactly the measured
    number of calls before charging the next segment. -/
inductive Bills (f : ℤ → Bool) (w l u n b : ℕ) : ℕ → List ℕ → List ℕ → ℕ → Prop
  | nil (fuel : ℕ) : Bills f w l u n b fuel [] [] 0
  | cons {fuel i frames t cost : ℕ} {seq bill : List ℕ}
      (tree : TailCount l u n b i frames t)
      (rest : Bills f w l u n b (fuel-(measured f l u n b i fuel).calls) seq bill cost) :
      Bills f w l u n b fuel (i::seq) (frames::bill)
        (localPrice w l u n b i t (scanAt w f l u n b i fuel)+cost)

private theorem last_calls (f : ℤ → Bool) (l u n b i k : ℕ)
    (last : (measured f l u n b i (k+1)).answer ≠ none ∨
      k+1 ≤ (measured f l u n b i (k+1)).calls) :
    (compactSearch f l u n b i (k+1)).calls = (measured f l u n b i (k+1)).calls := by
  rw [compactSearch]
  cases result : (measured f l u n b i (k+1)).answer with
  | some t =>
    dsimp only [measured,chosen] at result
    simp only [result]
    rfl
  | none =>
    have le := last.resolve_left (by exact fun h => h result)
    dsimp only [measured,chosen] at result le
    simp only [result,dite_eq_right (not_lt.mpr le)]
    rfl

private theorem next_calls (f : ℤ → Bool) (l u n b i k : ℕ)
    (miss : (measured f l u n b i (k+1)).answer = none)
    (paid : 0 < (measured f l u n b i (k+1)).calls)
    (left : (measured f l u n b i (k+1)).calls < k+1) :
    (compactSearch f l u n b i (k+1)).calls = (measured f l u n b i (k+1)).calls +
      (compactSearch f l u n b (chosen l u n b i+1)
        (k+1-(measured f l u n b i (k+1)).calls)).calls := by
  rw [compactSearch]
  dsimp only [measured,chosen] at miss paid left
  simp only [miss,dite_eq_left left,dite_eq_left paid]
  rfl

theorem segment_cost (w : ℕ) (h : Profile K d n b) {fuel : ℕ} {seq bill : List ℕ}
    (path : Segments f l u n b i fuel seq) (matchCost : List.Forall₂ (HybridCost l u n b) seq bill) :
    ∃ price, Bills f w l u n b fuel seq bill price ∧
      price ≤ seq.length * windowSlot w d + (compactSearch f l u n b i fuel).calls*(6*w) := by
  induction path generalizing bill with
  | empty => cases matchCost; exact ⟨0,.nil _,Nat.zero_le _⟩
  | last i k last =>
    cases matchCost with
    | cons paid tail =>
      cases tail
      obtain ⟨t,tree,limit⟩ := window_le w h paid f (k+1)
      refine ⟨_,.cons tree (.nil _),?_⟩
      rw [last_calls _ _ _ _ _ _ _ last,List.length_singleton,Nat.one_mul,Nat.add_zero]
      exact limit
  | more i k miss paid left tail ih =>
    cases matchCost with
    | cons head more =>
      obtain ⟨t,tree,limit⟩ := window_le w h head f (k+1)
      obtain ⟨price,suffix,le⟩ := ih more
      refine ⟨_,.cons tree suffix,?_⟩
      rw [next_calls _ _ _ _ _ _ _ miss paid left,List.length_cons,Nat.succ_mul,Nat.add_mul]
      apply (Nat.add_le_add limit le).trans
      exact le_of_eq (by ring)

def linearPrice (w : ℕ) (f : ℤ → Bool) (x : ℤ) (fuel : ℕ) :=
  scanPrice w f x (x+fuel-1) fuel

def SelectionBill (w n b : ℕ) (f : ℤ → Bool) (st : State) (fuel windows work price : ℕ) : Prop :=
  match st.previous,st.intervals with
  | none,_ => price = linearPrice w f (ceilDiv n (3*b)) fuel
  | some s,[p] =>
    let first := (ceilDiv (2*(p.2*s-2*b)) n).toNat
    ∃ seq bill, Segments f p.1.toNat p.2.toNat n b first fuel seq ∧
      List.Forall₂ (HybridCost p.1.toNat p.2.toNat n b) seq bill ∧
      windows = seq.length ∧ work = bill.sum ∧
      Bills f w p.1.toNat p.2.toNat n b fuel seq bill price
  | some _,[] => price = 0
  | some s,_::_::_ => price = linearPrice w f (s+1) fuel

theorem selection_price (w : ℕ) (h : Profile K d n b) {st : State} {fuel windows work : ℕ}
    (proof : Choice f K d n b st fuel windows work) :
    ∃ price, SelectionBill w n b f st fuel windows work price ∧
      price ≤ 2*w + windows * windowSlot w d + (choose f n b st fuel).calls*(6*w) := by
  have branch := proof.2.2.1
  have same := proof.2.1
  have linearBound (x : ℤ) :
      linearPrice w f x fuel ≤ 2*w + windows * windowSlot w d + (linear f x fuel).calls*(6*w) :=
    (scan_le w f x (x+fuel-1) fuel).trans
      (Nat.add_le_add_right (Nat.le_add_right _ _) _)
  cases prev : st.previous with
  | none =>
    refine ⟨linearPrice w f (ceilDiv n (3*b)) fuel,?_,?_⟩
    · simp [SelectionBill,prev]
    · simpa only [choose,prev] using linearBound (ceilDiv n (3*b))
  | some s =>
    cases parts : st.intervals with
    | nil => exact ⟨0,by simp [SelectionBill,prev,parts],Nat.zero_le _⟩
    | cons p tail =>
      cases tail with
      | nil =>
        simp only [Selected,prev,parts] at branch
        obtain ⟨seq,bill,path,matched,count,frames,_⟩ := branch
        obtain ⟨price,trace,limit⟩ := segment_cost w h path matched
        refine ⟨price,?_,?_⟩
        · simp only [SelectionBill,prev,parts]
          exact ⟨seq,bill,path,matched,count,frames,trace⟩
        · rw [← same,count]
          simp only [compactChoose,prev,parts,Int.toNat_natCast]
          exact limit.trans (Nat.add_le_add_right (Nat.le_add_left _ _) _)
      | cons q rest =>
        refine ⟨linearPrice w f (s+1) fuel,by simp [SelectionBill,prev,parts],?_⟩
        have many : 1 < (p::q::rest).length := by simp
        simpa only [choose,prev,parts,ite_eq_left many] using linearBound (s+1)

/-- Selection charges on the same initial state and successive states as
    Visits. Retain the guards, including the final unsuccessful visit. -/
inductive SelectionTrace (f : ℤ → Bool) (w n b : ℕ) : State → ℕ → ℕ → Prop
  | stopped {st : State} {fuel : ℕ}
      (done : readout st.intervals ≠ none ∨
        PaddingPublicIntervalReadout47.intervalTotal st.intervals ≤ 3 ∨ fuel = 0) :
      SelectionTrace f w n b st fuel 0
  | last {st : State} {k windows frames price : ℕ}
      (ready : readout st.intervals = none)
      (large : 3 < PaddingPublicIntervalReadout47.intervalTotal st.intervals)
      (bill : SelectionBill w n b f st (k+1) windows frames price)
      (stops : ∀ t, (choose f n b st (k+1)).answer = some t → t ≤ 0) :
      SelectionTrace f w n b st (k+1) price
  | step {st : State} {k windows frames price tail : ℕ} {t : ℤ}
      (ready : readout st.intervals = none)
      (large : 3 < PaddingPublicIntervalReadout47.intervalTotal st.intervals)
      (bill : SelectionBill w n b f st (k+1) windows frames price)
      (hit : (choose f n b st (k+1)).answer = some t) (positive : 0 < t)
      (later : SelectionTrace f w n b
        (nextState st (selectedStep n b st (choose f n b st (k+1)) t))
        (k+1-(choose f n b st (k+1)).calls) tail) :
      SelectionTrace f w n b st (k+1) (price+tail)

theorem selection_trace (w : ℕ) (h : Profile K d n b)
    {st : State} {fuel attempts windows ranges work : ℕ}
    (path : Visits f K d n b st fuel attempts windows ranges work) :
    ∃ price, SelectionTrace f w n b st fuel price ∧
      price ≤ attempts*(2*w) + windows*windowSlot w d + fuel*(6*w) := by
  induction path with
  | done done => exact ⟨0,.stopped done,Nat.zero_le _⟩
  | @final st k win z ready large proof stops =>
    obtain ⟨price,bill,le⟩ := selection_price w h proof
    refine ⟨price,.last ready large bill stops,?_⟩
    rw [Nat.one_mul]
    exact le.trans (Nat.add_le_add_left
      (Nat.mul_le_mul_right _ (choose_spec f n b st (k+1)).1) _)
  | @more st k win z a j m v t ready large proof hit pos later ih =>
    obtain ⟨price,bill,le⟩ := selection_price w h proof
    obtain ⟨tail,trace,rest⟩ := ih
    refine ⟨price+tail,.step ready large bill hit pos trace,?_⟩
    let calls := (choose f n b st (k+1)).calls
    have exactFuel : calls*(6*w) + (k+1-calls)*(6*w) = (k+1)*(6*w) := by
      rw [← Nat.add_mul,Nat.add_sub_of_le (choose_spec f n b st (k+1)).1]
    rw [← exactFuel,Nat.succ_mul,Nat.add_mul win j]
    change price ≤ 2*w+win*windowSlot w d + calls*(6*w) at le
    change tail ≤ a*(2*w)+j*windowSlot w d + (k+1-calls)*(6*w) at rest
    omega

/-- Both signed endpoints coincide with the natural quotients. The
    extra one is the latest value the scan can reach on exhaustion. -/
theorem scan_endpoints (h : Profile K d n b) (dom : Domain l u b)
    {q : ℕ} (high : q ≤ K) :
    let a := window ((l:ℤ),u) n b q
    n*q+(2*b+u-1) ≤ K*K+K ∧ n*q+(3*b-1) ≤ K*K+K ∧
    0 ≤ a.first ∧ a.first ≤ ((K*K+K : ℕ) : ℤ) ∧
    0 ≤ a.last ∧ a.last+1 ≤ ((K*K+K+1 : ℕ) : ℤ) := by
  obtain ⟨large,_,upper,room,_⟩ := h
  have ends := PaddingFastQuotientSigned47.signed_window_endpoints l u n b q (by omega) dom
  have product := Nat.mul_le_mul (show n ≤ K by omega) high
  have lu := dom.2.2
  have low : n*q + (2*b+u-1) ≤ K*K+K := by omega
  have up : n*q + (3*b-1) ≤ K*K+K := by omega
  have first : quotientLow u n b q ≤ K*K+K := (Nat.div_le_self _ _).trans low
  have last : quotientHigh l n b q ≤ K*K+K := (Nat.div_le_self _ _).trans up
  dsimp only
  rw [ends.1,ends.2]
  exact ⟨low,up,by omega,by omega,by omega,by omega⟩

theorem window_indices (h : Profile K d n b)
    (span : SpanCost K d l u n b i) :
    (∀ offset < 8, i+offset ≤ K) ∧ chosen l u n b i ≤ K := by
  have large := h.large
  have bound := span.1
  have loc : chosen l u n b i < i+3*b := span.2.2.1
  exact ⟨fun _ _ => by omega,by omega⟩

/-- All input branches, including the initial linear scan and subsequent
    linear scans, fit the common fixed-width allowance. -/
theorem linear_endpoints (h : Profile K d n b) {fuel : ℕ} (limit : fuel ≤ 2000000)
    {s : ℤ} (pos : 0 < s) (scale : s < 8*(b:ℤ)) :
    let first := ceilDiv n (3*b)
    0 ≤ first ∧ first+fuel ≤ K ∧ 0 < s+1 ∧ s+1+fuel ≤ K := by
  obtain ⟨large,wide,upper,room,_⟩ := h
  have den : 0 < 3*(b:ℤ) := by omega
  have low := ceil_nonnegative (n:ℤ) _ (by omega) den
  have high := ceil_inside den (show Inside ((n:ℤ)+1) n by unfold Inside; omega)
  unfold Inside at high
  dsimp only
  omega

/-- All selection charges other than Euclidean sums. -/
def selectionBudget (w d budget : ℕ) :=
  (budget+1)*(2*w) + budget*windowSlot w d + budget*(6*w)

theorem charged_selection (h : Profile K d n b) {st : State}
    {budget attempts windows ranges work : ℕ}
    (path : Visits f K d n b st budget attempts windows ranges work)
    (tries : attempts ≤ budget+1) (paid : windows ≤ budget) (w : ℕ) :
    ∃ price, SelectionTrace f w n b st budget price ∧
      price ≤ selectionBudget w d budget := by
  obtain ⟨price,trace,limit⟩ := selection_trace w h path
  exact ⟨price,trace,limit.trans (Nat.add_le_add (Nat.add_le_add
    (Nat.mul_le_mul_right _ tries) (Nat.mul_le_mul_right _ paid)) le_rfl)⟩

#print axioms scan_le
#print axioms direct_le
#print axioms direct_step
#print axioms splits_le
#print axioms tail_count
#print axioms window_le
#print axioms segment_cost
#print axioms selection_price
#print axioms selection_trace
#print axioms scan_endpoints
#print axioms window_indices
#print axioms linear_endpoints
#print axioms charged_selection

end Cryptopals.IntervalVisits
