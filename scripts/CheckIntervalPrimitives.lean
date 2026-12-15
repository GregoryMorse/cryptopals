import CheckIntervalBitCost

/-!
Numerical costs for interval refinement and public readout. Prices extend
the fixed-width model of IntervalBitCost. One comparison, addition,
subtraction or sign change costs w, a product costs w² and a Euclidean
division or remainder costs 2w². These are arithmetic weights only.
-/

set_option autoImplicit false

namespace Cryptopals.IntervalPrimitives

open ModularArithmetic PaddingPublicCandidateReadout47 PaddingPublicIntervalReadout47
open PaddingIntervals PaddingSourceController PaddingPublicEarlyController47
open PaddingOracleSourceTrace PaddingOracleHostRefine PaddingOracleHostMerge
open PaddingWholeWork47 PaddingRefinementWork47
open IntervalGrowth IntervalArithmetic IntervalStorage IntervalBitCost

/-- Linear operations, products and divisions, in that order. -/
def fee (w linear products divisions : ℕ) :=
  linear*w + products*w^2 + divisions*(2*w^2)

theorem fee_mono (w : ℕ) {a b c d e f : ℕ} (p : a ≤ d) (q : b ≤ e) (r : c ≤ f) :
    fee w a b c ≤ fee w d e f :=
  Nat.add_le_add (Nat.add_le_add (Nat.mul_le_mul_right _ p)
    (Nat.mul_le_mul_right _ q)) (Nat.mul_le_mul_right _ r)

/-- The zero case has one test and one remainder. A positive frame tests
    zero and parity, divides by two, takes parity, and squares and reduces.
    An odd frame also reduces the base, multiplies and reduces again. -/
def powerCost (w e : ℕ) : ℕ :=
  if _zero : e = 0 then fee w 1 0 1
  else powerCost w (e/2) +
    if e%2 = 0 then fee w 2 1 3 else fee w 2 2 5
termination_by e
decreasing_by omega

def powerCeiling (w bits : ℕ) := fee w 1 0 1 + bits * fee w 2 2 5

/-- A trace of the arithmetic operands in the given powMod equations.
    The frame count includes the base case. -/
inductive PowerTrace (w a n : ℕ) : ℕ → ℕ → ℕ → Prop
  | zero (fits : 1 < 2^w) : PowerTrace w a n 0 1 (fee w 1 0 1)
  | next {e depth price : ℕ} (positive : 0 < e)
      (child : PowerTrace w a n (e/2) depth price)
      (square : powMod a (e/2) n * powMod a (e/2) n < 2^w)
      (multiply : (powMod a (e/2) n * powMod a (e/2) n % n) * (a%n) < 2^w)
      (value : powMod a e n =
        let s := powMod a (e/2) n * powMod a (e/2) n % n
        if e%2 = 0 then s else s * (a%n) % n) :
      PowerTrace w a n e (depth+1)
        (price + if e%2 = 0 then fee w 2 1 3 else fee w 2 2 5)

variable {w n e x bits : ℕ}

theorem power_trace (pn : 0 < n) (wide : n*n < 2^w)
    (exp : e < 2^bits) (a : Fin n) :
    (∃ depth, PowerTrace w a.val n e depth (powerCost w e) ∧ depth ≤ bits+1) ∧
    powerCost w e ≤ powerCeiling w bits := by
  have one : 1 < 2^w := (Nat.mul_le_mul pn pn).trans_lt wide
  induction bits generalizing e with
  | zero =>
    have zero : e = 0 := by simpa using exp
    subst e
    rw [powerCost]
    simp only [↓reduceDIte,powerCeiling,Nat.zero_mul,Nat.add_zero]
    exact ⟨⟨1,.zero one,le_rfl⟩,le_rfl⟩
  | succ k ih =>
    by_cases zero : e = 0
    · subst e
      rw [powerCost]
      simp only [↓reduceDIte]
      exact ⟨⟨1,.zero one,by omega⟩,Nat.le_add_right _ _⟩
    rw [pow_succ] at exp
    have half := (Nat.div_lt_iff_lt_mul (by decide : 0 < 2)).mpr exp
    obtain ⟨⟨depth,child,size⟩,bound⟩ := ih half
    have h := powMod_bound a.val (e/2) n pn
    have sq := (Nat.mul_le_mul h.le h.le).trans_lt wide
    have prod := (Nat.mul_le_mul (Nat.mod_lt (powMod a.val (e/2) n *
      powMod a.val (e/2) n) pn).le (Nat.mod_lt a.val pn).le).trans_lt wide
    rw [powerCost,dite_eq_right zero]
    refine ⟨⟨depth+1,.next (by omega) child sq prod ?_,by omega⟩,?_⟩
    · rw [powMod,dite_eq_right zero]
    · have frame : (if e%2 = 0 then fee w 2 1 3 else fee w 2 2 5) ≤ fee w 2 2 5 := by
        split
        · exact fee_mono _ le_rfl (by decide) (by decide)
        · exact le_rfl
      unfold powerCeiling at *
      rw [Nat.succ_mul,← Nat.add_assoc]
      exact Nat.add_le_add bound frame

/-- Include the equality check and a possible increment of the count.
    The recursion stops at the very first match. -/
def checkCost (w n e x : ℕ) : List (Fin n) → ℕ
  | [] => 0
  | a::rest => powerCost w e + w +
    if powMod a.val e n = x then 0 else w + checkCost w n e x rest

theorem checks_le (pn : 0 < n) (wide : n*n < 2^w) (exp : e < 2^bits)
    (x : ℕ) (xs : List (Fin n)) :
    checkCost w n e x xs ≤
      (checkedReadout n e x xs).2 * (powerCeiling w bits + 2*w) := by
  induction xs with
  | nil => simp [checkCost,checkedReadout]
  | cons a xs ih =>
    have price := (power_trace pn wide exp a).2
    by_cases ok : powMod a.val e n = x
    · simp only [checkCost,checkedReadout,ok,↓reduceIte,Nat.one_mul]
      omega
    · simp only [checkCost,checkedReadout,ok,↓reduceIte]
      rw [Nat.succ_mul]
      omega

/-- Only one terminal population can be expanded. This also covers
    stopping on an empty list and failure of all public checks. -/
def FinalCheck (w bits n e x : ℕ) (r : EarlyReport) : Prop :=
  r.powers = 0 ∨
    let xs := intervalCandidateList n r.state.intervals
    intervalTotal r.state.intervals ≤ 3 ∧ xs.length ≤ 3 ∧
    (checkedReadout n e x xs).2 = r.powers ∧
    checkCost w n e x xs ≤ r.powers * (powerCeiling w bits + 2*w)

theorem final_check (pn : 0 < n) (wide : n*n < 2^w) (exp : e < 2^bits)
    (f : ℤ → Bool) (x : ℕ) (b : ℤ) (st : State) (fuel : ℕ) :
    FinalCheck w bits n e x (runPublic f n e x b st fuel) := by
  induction fuel using Nat.strongRecOn generalizing st with
  | ind fuel ih =>
    rw [runPublic.eq_def]
    cases read : readout st.intervals with
    | some value => exact Or.inl rfl
    | none =>
      by_cases small : intervalTotal st.intervals ≤ 3
      · simp only [small,↓reduceIte]
        have size := canonical_values_length_le n (intervalValuesAll st.intervals)
        rw [interval_values_length] at size
        exact Or.inr ⟨small,size.trans small,rfl,checks_le pn wide exp x _⟩
      simp only [small,↓reduceIte]
      cases fuel with
      | zero => exact Or.inl rfl
      | succ k =>
        let r := choose f n b st (k+1)
        cases found : (choose f n b st (k+1)).answer with
        | none =>
          simp only [found]
          exact Or.inl rfl
        | some a =>
          by_cases pos : 0 < a
          · have paid := ((choose_spec f n b st (k+1)).2.2.2 a found).2.2
            have left : 0 < r.calls := paid
            simp only [found,dite_eq_left pos,dite_eq_left paid]
            exact ih (k+1-r.calls) (by omega) (nextState st (selectedStep n b st r a))
          · simp only [found,dite_eq_right pos]
            exact Or.inl rfl

/-- Two endpoint products, two constant products, one ceiling and one
    floor. The nine linear charges cover three subtractions, two sign
    changes, a clamp and the three operations for the range length.
    Per proposal they cover the offset, three sums or differences, two
    sign changes, two clamps and the nonempty test. -/
def endpoints (w : ℕ) := fee w 9 4 2
def proposal (w : ℕ) := fee w 9 4 2

def indices (i : Interval) (s n b : ℤ) :=
  intRange (max 0 (ceilDiv (i.1*s-(3*b-1)) n)) ((i.2*s-2*b)/n)

/-- Charge all proposed intersections, before filtering out empty ones. -/
def rawCost (w : ℕ) (s n b : ℤ) (xs : List Interval) :=
  (xs.map (fun i => endpoints w +
    ((indices i s n b).map (fun _ => proposal w)).sum)).sum

theorem raw_cost (w : ℕ) (s n b : ℤ) (xs : List Interval) :
    rawCost w s n b xs = xs.length * endpoints w + proposalCount xs s n b * proposal w := by
  induction xs with
  | nil => simp [rawCost,proposalCount]
  | cons i xs ih =>
    have len : (indices i s n b).length = quotientCount i s n b := intRange_length _ _
    have price : ((indices i s n b).map (fun _ => proposal w)).sum =
        quotientCount i s n b * proposal w := by
      rw [← len]
      generalize indices i s n b = seq
      induction seq with
      | nil => simp
      | cons a seq hyp =>
        rw [List.map_cons,List.sum_cons,List.length_cons,Nat.succ_mul,hyp,Nat.add_comm]
    unfold rawCost at *
    rw [List.map_cons,List.sum_cons,price,ih,List.length_cons,Nat.succ_mul,
        proposalCount,Nat.add_mul]
    omega

/-- At most three comparisons per lexicographic test. A merge visit
    pays for successor, comparison and maximum, even on an empty stack. -/
def refineCost (w : ℕ) (n b : ℤ) (st : State) : List Step → ℕ
  | [] => 0
  | a::rest =>
    let raw := rawRefine st.intervals a.multiplier n b
    rawCost w a.multiplier n b st.intervals +
      (sortMeasured raw).2*(3*w) + (sortIntervals raw).length*(3*w) +
      refineCost w n b (nextState st a) rest

def inputRows (st : State) : List Step → ℕ
  | [] => 0
  | a::rest => st.intervals.length + inputRows (nextState st a) rest

theorem refinement_equation (w : ℕ) (n b : ℤ) (st : State) (seq : List Step) :
    refineCost w n b st seq =
      inputRows st seq * endpoints w +
      proposalsAlong n b st seq * proposal w +
      sortComparisonsAlong n b st seq * (3*w) +
      mergePassesAlong n b st seq * (3*w) := by
  induction seq generalizing st with
  | nil => simp [refineCost,inputRows,proposalsAlong,sortComparisonsAlong,mergePassesAlong]
  | cons a seq ih =>
    rw [refineCost,raw_cost,ih,inputRows,proposalsAlong,sortComparisonsAlong,mergePassesAlong]
    ring

theorem input_rows_le {n b d : ℕ} {st : State} {seq : List Step}
    (chain : TraceFits d n b st seq) : inputRows st seq ≤ seq.length*185 := by
  induction seq generalizing st with
  | nil => simp [inputRows]
  | cons a seq ih =>
    have here := (trace_head chain).size
    rw [TraceFits] at chain
    have later := ih chain.2.2.2
    rw [inputRows,List.length_cons,Nat.succ_mul]
    omega

def refinementBudget (w budget : ℕ) := budget*185*(endpoints w + proposal w + 6*w)

/-- The price uses the smaller remaining budget, including zero, rather
    than the global cap when the controller starts part way through. -/
theorem refinement_le {n b d budget : ℕ} {st : State} {seq : List Step}
    (chain : TraceFits d n b st seq) (depth : seq.length ≤ budget)
    (props : proposalsAlong n b st seq ≤ budget*185)
    (sorted : sortComparisonsAlong n b st seq ≤ budget*185)
    (merged : mergePassesAlong n b st seq ≤ budget*185) (w : ℕ) :
    refineCost w n b st seq ≤ refinementBudget w budget := by
  have count := (input_rows_le chain).trans (Nat.mul_le_mul_right 185 depth)
  rw [refinement_equation]
  apply (Nat.add_le_add (Nat.add_le_add (Nat.add_le_add
    (Nat.mul_le_mul_right (endpoints w) count)
    (Nat.mul_le_mul_right (proposal w) props))
    (Nat.mul_le_mul_right (3*w) sorted)) (Nat.mul_le_mul_right (3*w) merged)).trans
  exact le_of_eq (by unfold refinementBudget; ring)

/-- A signed value with room for its negation as used by ceilDiv. -/
def Inside (m z : ℤ) := -m < z ∧ z < m

theorem floor_inside {m d z : ℤ} (pos : 0 < d) (size : Inside m z) :
    Inside m (z/d) := by
  obtain ⟨lo,hi⟩ := size
  have one : 1 ≤ d := by omega
  have low := mul_le_mul_of_nonpos_left one (show -m+1 ≤ 0 by omega)
  have high := Int.mul_le_mul_of_nonneg_left one (show 0 ≤ m by omega)
  rw [Int.mul_one] at low high
  have bottom := (Int.le_ediv_iff_mul_le pos).mpr (show (-m+1)*d ≤ z by omega)
  exact ⟨by omega,(Int.ediv_lt_iff_lt_mul pos).mpr (by omega)⟩

theorem ceil_inside {m d z : ℤ} (pos : 0 < d) (size : Inside m z) :
    Inside m (ceilDiv z d) := by
  obtain ⟨lo,hi⟩ := size
  obtain ⟨_,_⟩ := floor_inside pos (show Inside m (-z) by unfold Inside; omega)
  unfold Inside ceilDiv
  omega

/-- Include the quotient endpoints and range-length arithmetic even
    when the range is empty. The products and numerators are in RowBits. -/
def RowOperands (n b s : ℤ) (i : Interval) : Prop :=
  let m := 32*b*b
  let lo := i.1*s-(3*b-1)
  let hi := i.2*s-2*b
  let first := max 0 (ceilDiv lo n)
  let last := hi/n
  RowBits n b s i ∧ Inside m (ceilDiv lo n) ∧ Inside m first ∧
  Inside m last ∧ Inside (m+1) (last-first) ∧ Inside (m+1) (last-first+1) ∧
  ∀ q ∈ indices i s n b, Inside m q ∧ Inside m (ceilDiv (2*b+q*n) s) ∧
    Inside m ((3*b-1+q*n)/s) ∧ Inside m (refineRange i s q n b).1 ∧
    Inside m (refineRange i s q n b).2

theorem row_operands {n b s : ℤ} {i : Interval} (pn : 0 < n) (pos : 0 < s)
    (dom : 2*b ≤ i.1 ∧ i.1 ≤ i.2 ∧ i.2 < 3*b) (row : RowBits n b s i) :
    RowOperands n b s i := by
  let m := 32*b*b
  have keep := row
  unfold RowBits at row
  dsimp only at row
  obtain ⟨_,prod,_,high,lo1,lo2,hi1,hi2,qs⟩ := row
  have pm : 0 < m := by dsimp [m]; omega
  have bot := ceil_inside pn (show Inside m (i.1*s-(3*b-1)) from ⟨lo1,lo2⟩)
  have top := floor_inside pn (show Inside m (i.2*s-2*b) from ⟨by omega,hi2⟩)
  have nonneg := Int.ediv_nonneg hi1 pn.le
  have ord : 0 ≤ i.1 := by omega
  have endp := Int.mul_le_mul_of_nonneg_left (show 1 ≤ s by omega)
    (show 0 ≤ i.2 by omega)
  rw [Int.mul_one] at endp
  unfold RowOperands
  dsimp only
  refine ⟨keep,bot,?_,top,?_,?_,?_⟩
  · unfold Inside at *
    dsimp [m] at *
    omega
  · unfold Inside at *
    dsimp [m] at *
    omega
  · unfold Inside at *
    dsimp [m] at *
    omega
  · intro q hq
    obtain ⟨q0,_,_,_,a,c,d,e⟩ := qs q hq
    have low := ceil_inside pos (show Inside m (2*b+q*n) from ⟨by omega,c⟩)
    have up := floor_inside pos (show Inside m (3*b-1+q*n) from ⟨by omega,e⟩)
    have qn := (intRange_mem _ _ q).mp hq
    unfold Inside at *
    dsimp [m,refineRange] at *
    exact ⟨by constructor <;> omega,low,up,by constructor <;> omega,by constructor <;> omega⟩

def RowsFit (n b : ℤ) (st : State) : List Step → Prop
  | [] => True
  | a::rest => (∀ i ∈ st.intervals, RowOperands n b a.multiplier i) ∧
      RowsFit n b (nextState st a) rest

theorem rows_fit {n b : ℤ} (pn : 0 < n) {budget : ℕ} {st : State} {seq : List Step}
    (each : EachBound n b budget st seq) : RowsFit n b st seq := by
  induction seq generalizing st with
  | nil => trivial
  | cons a seq ih =>
    rw [EachBound] at each
    obtain ⟨dom,pos,_,_,row,_,_,tail⟩ := each
    exact ⟨fun i hi => row_operands pn pos (dom i hi) (row i hi),ih tail⟩

/-- Bounding by the sum of endpoint capacities also works for an empty
    list, independently of any separation invariant. -/
theorem total_le {d : ℕ} {xs : List Interval} (digits : Digits d xs) :
    intervalTotal xs ≤ xs.length * 2^d := by
  induction xs with
  | nil => simp [intervalTotal]
  | cons i xs ih =>
    obtain ⟨_,_,hi⟩ := digits i (by simp)
    have one : intervalCard i ≤ 2^d := by unfold intervalCard; omega
    have later := ih (fun p hp => digits p (by simp [hp]))
    unfold intervalTotal at *
    rw [List.map_cons,List.sum_cons,List.length_cons,Nat.succ_mul,Nat.add_comm]
    exact Nat.add_le_add later one

/-- All input, boundary and comparison charges for refinements share the
    same witness as the state encodings. Include a final threshold test
    for the returned state even if an earlier readout skipped it. -/
def Refinements (f : ℤ → Bool) (n b initial budget d w : ℕ) (r : EarlyReport) : Prop :=
  let st := initialState b initial
  Fits d r.state ∧
  ∃ seq, SourceExecution (fun t => f t = true) n b r.state st seq ∧
    seq.length ≤ r.calls ∧ TraceFits d n b st seq ∧ RowsFit n b st seq ∧
    refineCost w n b st seq ≤ refinementBudget w budget ∧
    inputRows st seq + r.state.intervals.length ≤ (budget+1)*185

theorem refinements {f : ℤ → Bool} {b d initial budget : ℕ}
    (h : Parameters n b) (full : 32768*b ≤ n) (room : 4*b ≤ 2^d)
    (limit : initial+budget ≤ 2000000) (run : Bounded f n e x b initial budget 185 370000000)
    (w : ℕ) :
    Refinements f n b initial budget d w
      (runPublic f n e x b (initialState b initial) budget) := by
  have large := h.large
  have pos : 0 < (n:ℤ) := by omega
  have cap := default_capacity h (by omega) (show budget ≤ 2000000 by omega)
  obtain ⟨calls,_,charge,_,last,seq,exec,depth,each,_⟩ := run
  have steps := depth.trans calls
  obtain ⟨_,_,_,props,merged,sorted⟩ :=
    prefix_cost h initial budget (by omega) _ seq exec steps charge
  obtain ⟨done,chain⟩ := trace_fits (by omega) room cap _ _ seq exec (charge.trans limit)
    each (by simp [initialState]) (by simp [initialState]) (by simp [PriorFits,initialState])
  have total := Nat.mul_le_mul_left budget cap
  refine ⟨done,seq,exec,depth,chain,rows_fit pos each,
    refinement_le chain steps (props.trans total) (sorted.trans total) (merged.trans total) w,?_⟩
  rw [Nat.succ_mul]
  exact Nat.add_le_add ((input_rows_le chain).trans (Nat.mul_le_mul_right _ steps)) last

#print axioms fee_mono
#print axioms power_trace
#print axioms checks_le
#print axioms final_check
#print axioms raw_cost
#print axioms refinement_equation
#print axioms input_rows_le
#print axioms refinement_le
#print axioms floor_inside
#print axioms ceil_inside
#print axioms row_operands
#print axioms rows_fit
#print axioms total_le
#print axioms refinements

end Cryptopals.IntervalPrimitives
