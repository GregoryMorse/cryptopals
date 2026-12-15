import CheckLiveBank

/-! Workspace at a refinement and at a terminal check. Every proposed
    intersection has a slot even if it is subsequently discarded. -/

set_option autoImplicit false

namespace Cryptopals.LiveRefinement

open PaddingIntervals PaddingSourceController PaddingPublicEarlyController47
open PaddingOracleSourceTrace PaddingOracleHostRefine PaddingOracleHostMerge
open PaddingPublicIntervalReadout47 PaddingRefinementWork47
open IntervalGrowth IntervalArithmetic IntervalStorage IntervalPrimitives LiveBank

variable {n b d v bits len : ℕ} {i : Interval} {s : ℤ}

def indexRow (n b s : ℤ) (i : Interval) : List ℤ :=
  let lo := i.1*s-(3*b-1)
  let hi := i.2*s-2*b
  let first := max 0 (ceilDiv lo n)
  let last := hi/n
  [i.1,i.2,s,i.1*s,i.2*s,lo,hi,-lo,ceilDiv lo n,first,last,last-first,last-first+1]

def proposalRow (n b s : ℤ) (i : Interval) (q : ℤ) : List ℤ :=
  let lo := 2*b+q*n
  let hi := 3*b-1+q*n
  let r := refineRange i s q n b
  [q,q+1,q*n,lo,hi,-lo,ceilDiv lo s,hi/s,r.1,r.2]

theorem index_row (h : Size n b d v bits len)
    (dom : 2*(b:ℤ) ≤ i.1 ∧ i.1 ≤ i.2 ∧ i.2 < 3*(b:ℤ))
    (pos : 0 < s) (scale : s < 8*(b:ℤ)) (price : RowOperands n b s i) :
    Row v (indexRow n b s i) := by
  obtain ⟨prod,low,start,stop,delta,count,_⟩ := price
  obtain ⟨_,_,_,_,_,_,_,_,_⟩ := prod
  unfold Inside at low start stop delta count
  have large := h.endpoints
  have room := h.head
  have bound : 32*(b:ℤ)*b+1 < limit v := by exact_mod_cast large
  refine ⟨by simp [indexRow],?_⟩
  intro z hz
  simp only [indexRow,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> omega

theorem proposal_row (h : Size n b d v bits len) (price : RowOperands n b s i)
    {q : ℤ} (member : q ∈ indices i s n b) :
    Row v (proposalRow n b s i q) := by
  obtain ⟨prod,_,_,_,_,_,each⟩ := price
  obtain ⟨_,_,_,_,_,_,_,_,values⟩ := prod
  obtain ⟨_,_,_,_,_,_,_,_⟩ := values q member
  obtain ⟨index,left,right,first,last⟩ := each q member
  unfold Inside at index left right first last
  have bound : 32*(b:ℤ)*b+1 < limit v := by exact_mod_cast h.endpoints
  refine ⟨by simp [proposalRow],?_⟩
  intro z hz
  simp only [proposalRow,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> omega

/-- Sorting and merging may use independent read, write and insertion
    cursors, including one-past-the-end. Each live pair is drawn from
    an endpoint buffer. The extra endpoint supports the adjacency test. -/
def mergeRow (r w j : ℕ) (a c : Interval) : List ℤ :=
  [r,w,j,↑(j+1),a.1,a.2,c.1,c.2,a.2+1,min a.1 c.1,max a.2 c.2]

theorem merge_row (h : Size n b d v bits len) {xs ys : List Interval}
    (a : Buffer d xs) (c : Buffer d ys) {x y : Interval}
    (hx : x ∈ xs) (hy : y ∈ ys)
    {r w j : ℕ} (read : r ≤ xs.length) (write : w ≤ ys.length) (step : j ≤ xs.length) :
    Row v (mergeRow r w j x y) := by
  obtain ⟨dx,nx,_⟩ := a
  obtain ⟨dy,ny,_⟩ := c
  obtain ⟨_,_,_⟩ := dx x hx
  obtain ⟨_,_,_⟩ := dy y hy
  have room := h.head
  refine ⟨by simp [mergeRow],?_⟩
  intro z hz
  simp only [mergeRow,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> omega

/-- During construction, a list may be only partly filled or permuted.
    Storage depends on its length and endpoint domain, not its order. -/
theorem buffer_partial {xs ys : List Interval} (full : Buffer d xs)
    (part : ∀ i ∈ ys, i ∈ xs) (count : ys.length ≤ xs.length) : Buffer d ys := by
  have digits : Digits d ys := fun i hi => full.1 i (part i hi)
  have size := count.trans full.2.1
  have width : ys.length * 2 * d ≤ 370*d :=
    Nat.mul_le_mul_right _ (by omega)
  exact ⟨digits,size,(packed_fits digits).trans_le (Nat.pow_le_pow_right (by decide) width)⟩

/-- At most three values are materialized. Keep both the raw integers
    and the filtered canonical list, including their two lengths. -/
def candidateRow (n : ℕ) (xs : List Interval) : List ℤ :=
  let raw := intervalValuesAll xs
  let values := intervalCandidateList n xs
  ([raw.length,values.length] : List ℤ) ++ raw.map Int.ofNat ++ values.map (fun x => (x.val : ℤ))

theorem candidate_row (h : Size n b d v bits len) {xs : List Interval}
    (digits : Digits d xs) (small : intervalTotal xs ≤ 3) : Row v (candidateRow n xs) := by
  have count : (intervalValuesAll xs).length ≤ 3 := (interval_values_length xs).trans_le small
  have short : (intervalCandidateList n xs).length ≤ 3 :=
    (canonical_values_length_le n _).trans count
  have head := h.head
  constructor
  · simp only [candidateRow,List.length_append,List.length_cons,List.length_nil,List.length_map]
    omega
  · intro z hz
    simp only [candidateRow,List.mem_append,List.mem_cons,List.not_mem_nil,or_false] at hz
    rcases hz with ((rfl|rfl)|inRaw)|checked
    · omega
    · omega
    · obtain ⟨value,hv,rfl⟩ := List.mem_map.mp inRaw
      obtain ⟨pair,hp,mem⟩ := List.mem_flatMap.mp hv
      obtain ⟨_,_,_⟩ := digits pair hp
      have inside := (mem_nat_interval_values pair.1.toNat pair.2.toNat value (by omega)).mp mem
      change value < limit v
      omega
    · obtain ⟨x,_,rfl⟩ := List.mem_map.mp checked
      exact x.isLt.trans head.2.1

def stateRow (st : State) (initial fuel tries windows ranges pos subtotal : ℕ) : List ℤ :=
  [st.queries,st.maximum,↑st.intervals.length,↑(intervalTotal st.intervals),
    initial,fuel,tries,windows,ranges,pos,subtotal,↑(pos+1),↑(fuel+initial),↑(st.queries+fuel)]

theorem state_row (h : Size n b d v bits len) {st : State}
    (fits : Fits d st) {initial fuel tries windows ranges pos subtotal : ℕ}
    (quota : initial+fuel ≤ 2000000) (attempts : tries ≤ fuel+1)
    (win : windows ≤ fuel) (counts : ranges ≤ fuel*(d+1))
    (index : pos ≤ st.intervals.length) (total : subtotal ≤ intervalTotal st.intervals) :
    Row v (stateRow st initial fuel tries windows ranges pos subtotal) := by
  have pop := ((total_le fits.endpoints).trans
    (Nat.mul_le_mul_right _ fits.size)).trans_lt h.population
  have maxRanges := Nat.mul_le_mul_right (d+1) (show fuel ≤ 2000001 by omega)
  have room := h.cursors
  have size := fits.size
  have calls := fits.count
  have peak := fits.peak
  refine ⟨by simp [stateRow],?_⟩
  intro z hz
  simp only [stateRow,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> omega

/-- All terminal reports are covered, including a direct singleton
    readout and a missing result. -/
theorem report_value (f : ℤ → Bool) (n e x : ℕ) (b : ℤ) (st : State) (fuel : ℕ) :
    let r := runPublic f n e x b st fuel
    ∀ z, r.answer = some z → r.state.intervals = [(z,z)] ∨ (0 ≤ z ∧ z < (n : ℤ)) := by
  induction fuel using Nat.strongRecOn generalizing st with
  | ind fuel ih =>
    rw [runPublic.eq_def]
    cases read : readout st.intervals with
    | some value =>
      simp only [Option.some.injEq]
      intro z eq
      subst z
      exact Or.inl (readout_some _ _ read)
    | none =>
      by_cases small : intervalTotal st.intervals ≤ 3
      · simp only [small,↓reduceIte]
        intro z hz
        obtain ⟨value,_,eq⟩ := Option.map_eq_some_iff.mp hz
        have less := value.isLt
        right
        omega
      simp only [small,↓reduceIte]
      cases fuel with
      | zero => simp
      | succ k =>
        cases hit : (choose f n b st (k+1)).answer with
        | none => simp [hit]
        | some t =>
          by_cases pos : 0 < t
          · have paid := (choose_spec f n b st (k+1)).2.2.2 t hit
            have active : 0 < (choose f n b st (k+1)).calls := paid.2.2
            simp only [hit,pos,active,↓reduceDIte]
            exact ih (k+1-(choose f n b st (k+1)).calls) (by omega) _
          · simp [hit,pos]

#print axioms index_row
#print axioms proposal_row
#print axioms merge_row
#print axioms buffer_partial
#print axioms candidate_row
#print axioms state_row
#print axioms report_value

end Cryptopals.LiveRefinement
