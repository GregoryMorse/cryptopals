import CheckLiveSearch
import CheckLiveRefinement

/-! Lift the local bounds to each prefix of the actual execution.
    The terminal suffix is included even if the last selection fails. -/

set_option autoImplicit false

namespace Cryptopals.LiveTrace

open PaddingIntervals PaddingSourceController PaddingPublicEarlyController47
open PaddingOracleSourceTrace PaddingOracleHostRefine PaddingOracleHostMerge
open PaddingPublicIntervalReadout47 PaddingRefinementWork47
open IntervalGrowth IntervalArithmetic IntervalStorage IntervalPrimitives
open LiveBank LiveSearch LiveRefinement
open PaddingOracleHistory PaddingFastSourceChoice47

variable {n b d v bits len l u i fuel budget initial : ℕ} {f : ℤ → Bool}
variable {st final : State} {seq : List Step}

/-- The suffix at any interruption. Neither the visited history nor
    the future suffix needs to be represented by the running program. -/
inductive At : State → List Step → State → List Step → Prop
  | here (st : State) (seq : List Step) : At st seq st seq
  | later {st now : State} {a : Step} {seq tail : List Step} (step : At (nextState st a) seq now tail) :
      At st (a::seq) now tail

def picture (n b : ℕ) (st : State) : List Step → Snapshot
  | [] => ⟨st,[],[],st⟩
  | a::_ =>
    let raw := rawRefine st.intervals a.multiplier n b
    ⟨st,raw,sortIntervals raw,nextState st a⟩

theorem suffix {now : State} {tail : List Step}
    (chain : TraceFits d n b st seq) (bounds : EachBound n b budget st seq)
    (atStep : At st seq now tail) :
    TraceFits d n b now tail ∧ EachBound n b budget now tail := by
  induction atStep with
  | here => exact ⟨chain,bounds⟩
  | later _ ih =>
    rw [TraceFits] at chain
    rw [EachBound] at bounds
    exact ih chain.2.2.2 bounds.2.2.2.2.2.2.2

theorem picture_valid (chain : TraceFits d n b st seq) :
    IntervalStorage.Valid d (picture n b st seq) := by
  cases seq with
  | nil =>
    have zero : Buffer d [] := by simp [Buffer,Digits,packed]
    exact ⟨chain,zero,zero,chain⟩
  | cons a rest => exact snapshot_valid chain

theorem domains (bounds : EachBound n b budget st seq) : IntervalDomain b st.intervals := by
  cases seq with
  | nil => exact bounds
  | cons a rest => exact bounds.1

theorem previous (h : Size n b d v bits len) (fits : Fits d st)
    {s : ℤ} (prior : st.previous = some s) : 0 < s ∧ s < 8*(b:ℤ) := by
  have pair := fits.prev s prior
  have size : (2:ℤ)^d = 4*(b:ℤ) := by exact_mod_cast h.width
  rw [pow_succ,show (↑(2:ℕ):ℤ)^d = 4*(b:ℤ) from size] at pair
  omega

/-- Every list of visits ending early or using the entire quota stays
    within the initial index plus 3b times the available quota. -/
theorem segment_bounds (h : Size n b d v bits len) (dom : Domain l u b)
    {starts : List ℕ} (events : Segments f l u n b i fuel starts)
    (fits : i+3*b*fuel ≤ 2^v) :
    ∀ j ∈ starts, j+3*b ≤ 2^v := by
  induction events with
  | empty => simp
  | last i k _ =>
    rw [Nat.mul_succ] at fits
    intro j member
    have := List.mem_singleton.mp member
    omega
  | @more i k tail miss paid left later ih =>
    rw [Nat.mul_succ] at fits
    have here : i+3*b ≤ 2^v := by omega
    have bound : chosen l u n b i < i+3*b := (span_cost h.shape dom here).2.2.1
    have amount := Nat.mul_le_mul_left (3*b)
      (show k+1-(measured f l u n b i (k+1)).calls ≤ k by omega)
    intro j member
    rcases List.mem_cons.mp member with rfl|rest
    · exact here
    · exact ih (by omega) j rest

/-- Membership comes from a concrete selection starting at the previous
    value. Every later range is reached by the same measured recurrence. -/
inductive Visited (f : ℤ → Bool) (n b : ℕ) (st : State) : ℕ → ℕ → ℕ → Prop
  | atRange {s : ℤ} {p : Interval} {starts : List ℕ} {fuel i : ℕ}
      (previous : st.previous = some s) (single : st.intervals = [p])
      (quota : fuel ≤ 2000000)
      (run : Segments f p.1.toNat p.2.toNat n b
        (ceilDiv (2*(p.2*s-2*b)) n).toNat fuel starts)
      (visited : i ∈ starts) : Visited f n b st p.1.toNat p.2.toNat i

theorem visited_room (h : Size n b d v bits len) (fits : Fits d st)
    (dom : IntervalDomain b st.intervals) (visit : Visited f n b st l u i) :
    Domain l u b ∧ i+3*b ≤ 2^v ∧ WindowRoom l u n b d v i := by
  cases visit with
  | @atRange s p starts fuel _ prev single quota run visited =>
    obtain ⟨lo,ord,hi⟩ := dom p (by simp [single])
    obtain ⟨pos,scale⟩ := previous h fits prev
    have domain : Domain p.1.toNat p.2.toNat b := by unfold Domain; omega
    have start := first_fits h.shape hi pos scale quota
    have bound := segment_bounds h domain run start _ visited
    exact ⟨domain,bound,window_room h domain (span_cost h.shape domain bound)⟩

/-- The selected multiplier and the previous-value product need to fit
    even before the initial index is converted to a natural number. -/
def seedRow (p : Interval) (s : ℤ) (n b : ℕ) : List ℤ :=
  let z := 2*(p.2*s-2*b)
  [s,p.1,p.2,p.2*s,p.2*s-2*b,z,-z,ceilDiv z n,↑(ceilDiv z n).toNat]

theorem seed_row (h : Size n b d v bits len) {p : Interval} {s : ℤ}
    (dom : 2*(b:ℤ) ≤ p.1 ∧ p.1 ≤ p.2 ∧ p.2 < 3*(b:ℤ))
    (pos : 0 < s) (scale : s < 8*(b:ℤ)) : Row v (seedRow p s n b) := by
  have head := h.head
  have wide := h.shape.wide
  have full : 16*(b:ℤ) ≤ n := by exact_mod_cast wide
  have bound : (n:ℤ)*n < limit v := by exact_mod_cast h.products
  have lo : 0 ≤ p.2*s := Int.mul_nonneg (by omega) pos.le
  have up : 2*(p.2*s) ≤ (n:ℤ)*n := by
    rw [← mul_assoc]
    exact Int.mul_le_mul (by omega) (by omega) pos.le (by omega)
  have size : Inside (limit v) (2*(p.2*s-2*b)) := by unfold Inside; omega
  have result := ceil_inside (show 0 < (n:ℤ) by omega) size
  unfold Inside at size result
  refine ⟨by simp [seedRow],?_⟩
  intro z hz
  simp only [seedRow,List.mem_cons,List.not_mem_nil,or_false] at hz
  rcases hz with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> omega

/-- A local register group at a control point. Numeric parameters are
    loop positions, input data or actual counters. Membership does not
    presuppose a storage bound. -/
inductive Local (f : ℤ → Bool) (n b d : ℕ) (st : State) (tail : List Step) :
    List ℤ → Prop
  | empty : Local f n b d st tail []
  | counters {initial fuel tries windows ranges pos subtotal : ℕ}
      (quota : initial+fuel ≤ 2000000) (attempts : tries ≤ fuel+1)
      (win : windows ≤ fuel) (counts : ranges ≤ fuel*(d+1))
      (index : pos ≤ st.intervals.length) (total : subtotal ≤ intervalTotal st.intervals) :
      Local f n b d st tail (stateRow st initial fuel tries windows ranges pos subtotal)
  | small (test : intervalTotal st.intervals ≤ 3) :
      Local f n b d st tail (candidateRow n st.intervals)
  | seed {p : Interval} {s : ℤ} (member : p ∈ st.intervals) (prev : st.previous = some s) :
      Local f n b d st tail (seedRow p s n b)
  | initial {fuel t : ℕ} (limit : fuel ≤ 2000000) (time : t ≤ fuel) :
      Local f n b d st tail (scanRow (ceilDiv n (3*b)) (ceilDiv n (3*b)+fuel-1) fuel t)
  | linear {fuel t : ℕ} {s : ℤ} (prev : st.previous = some s)
      (limit : fuel ≤ 2000000) (time : t ≤ fuel) :
      Local f n b d st tail (scanRow (s+1) (s+1+fuel-1) fuel t)
  | band {l u i q : ℕ} (visit : Visited f n b st l u i)
      (low : i ≤ q) (high : q < i+3*b) :
      Local f n b d st tail (bandRow l u n b i q)
  | scanning {l u i q fuel t : ℕ} (visit : Visited f n b st l u i)
      (low : i ≤ q) (high : q < i+3*b) (limit : fuel ≤ 2000000) (time : t ≤ fuel) :
      Local f n b d st tail (scanRow (PaddingSourceSeek.window ((l:ℤ),u) n b q).first
        (PaddingSourceSeek.window ((l:ℤ),u) n b q).last fuel t)
  | split {l u i j k t : ℕ} (visit : Visited f n b st l u i)
      (order : j ≤ k) (high : k ≤ i+3*b) (depth : t ≤ d+1) :
      Local f n b d st tail (splitRow l u n b j k t)
  | indices {a : Step} {rest : List Step} {p : Interval}
      (step : tail = a::rest) (member : p ∈ st.intervals) :
      Local f n b d st tail (indexRow n b a.multiplier p)
  | proposal {a : Step} {rest : List Step} {p : Interval} {q : ℤ}
      (step : tail = a::rest) (member : p ∈ st.intervals)
      (proposed : q ∈ IntervalPrimitives.indices p a.multiplier n b) :
      Local f n b d st tail
        (indexRow n b a.multiplier p ++ proposalRow n b a.multiplier p q)
  | merge {r w j : ℕ} {a c : Interval}
      (left : a ∈ (picture n b st tail).raw) (right : c ∈ (picture n b st tail).sorted)
      (read : r ≤ (picture n b st tail).raw.length)
      (write : w ≤ (picture n b st tail).sorted.length)
      (insert : j ≤ (picture n b st tail).raw.length) :
      Local f n b d st tail (mergeRow r w j a c)

theorem local_row (h : Size n b d v bits len) (chain : TraceFits d n b st seq)
    (bounds : EachBound n b budget st seq) {row : List ℤ} (event : Local f n b d st seq row) :
    Row v row := by
  have fits := trace_head chain
  have dom := domains bounds
  have large := h.shape.large
  have pos : 0 < (n:ℤ) := by have := h.head.1; omega
  cases event with
  | empty => exact LiveBank.empty _
  | counters quota attempts win counts index total =>
    exact state_row h fits quota attempts win counts index total
  | small test => exact candidate_row h fits.endpoints test
  | seed member prev =>
    obtain ⟨ps,sc⟩ := previous h fits prev
    exact seed_row h (dom _ member) ps sc
  | initial limit time =>
    exact (linear_rows h (s := 1) (by decide) (by omega) limit time).1
  | linear prev limit time =>
    obtain ⟨ps,sc⟩ := previous h fits prev
    exact (linear_rows h ps sc limit time).2
  | band visit low high =>
    exact ((visited_room h fits dom visit).2.2.1 _ low high).1
  | scanning visit low high limit time =>
    exact ((visited_room h fits dom visit).2.2.1 _ low high).2 _ limit _ time
  | split visit order high depth =>
    obtain ⟨domain,endBound,_⟩ := visited_room h fits dom visit
    exact (split_row h domain order (high.trans endBound) depth).1
  | indices step member =>
    subst seq
    rw [EachBound] at bounds
    obtain ⟨_,ps,_,scale,all,_⟩ := bounds
    have row := row_operands pos ps (dom _ member) (all _ member)
    exact index_row h (dom _ member) ps scale row
  | proposal step member proposed =>
    subst seq
    rw [EachBound] at bounds
    obtain ⟨_,ps,_,scale,all,_⟩ := bounds
    have row := row_operands pos ps (dom _ member) (all _ member)
    have first := index_row h (dom _ member) ps scale row
    have second := proposal_row h row proposed
    refine ⟨by simp [indexRow,proposalRow],?_⟩
    intro z hz
    exact (List.mem_append.mp hz).elim (first.2 z) (second.2 z)
  | merge left right read write insert =>
    have lists := picture_valid chain
    exact merge_row h lists.raw lists.sorted left right read write insert

theorem at_end {ok : ℤ → Prop}
    (run : SourceExecution ok n b final st seq) : At st seq final [] := by
  induction seq generalizing st with
  | nil =>
    change st = final at run
    subst st
    exact .here _ _
  | cons a rest ih =>
    rw [SourceExecution] at run
    exact .later (ih run.2.2.2.2.2.2.2)

/-- Forward counters on the same steps as the controller. A final
    unsuccessful selection is charged even though it adds no step.
    The price witness is proof data. It need not be accumulated. -/
inductive Timeline (f : ℤ → Bool) (n b d v : ℕ) :
    State → ℕ → List Step → ℕ → ℕ → ℕ → ℕ → ℕ → ℕ → Prop
  | done {st : State} {fuel a j m : ℕ}
      (stop : readout st.intervals ≠ none ∨ intervalTotal st.intervals ≤ 3 ∨ fuel = 0) :
      Timeline f n b d v st fuel [] a j m a j m
  | last {st : State} {k w z a j m : ℕ}
      (openList : readout st.intervals = none) (large : 3 < intervalTotal st.intervals)
      (proof : Choice f (2^v) d n b st (k+1) w z)
      (stops : ∀ t, (choose f n b st (k+1)).answer = some t → t ≤ 0) :
      Timeline f n b d v st (k+1) [] a j m (a+1) (j+w)
        (m+(compactChoose f n b st (k+1)).rangeCounts)
  | next {st : State} {tail : List Step} {k w z a j m A J M : ℕ} {t : ℤ}
      (openList : readout st.intervals = none) (large : 3 < intervalTotal st.intervals)
      (proof : Choice f (2^v) d n b st (k+1) w z)
      (hit : (choose f n b st (k+1)).answer = some t) (positive : 0 < t)
      (later : Timeline f n b d v
        (nextState st (selectedStep n b st (choose f n b st (k+1)) t))
        (k+1-(choose f n b st (k+1)).calls) tail (a+1) (j+w)
        (m+(compactChoose f n b st (k+1)).rangeCounts) A J M) :
      Timeline f n b d v st (k+1)
        (selectedStep n b st (choose f n b st (k+1)) t :: tail) a j m A J M

theorem monotone {a j m A J M : ℕ}
    (path : Timeline f n b d v st fuel seq a j m A J M) : a ≤ A ∧ j ≤ J ∧ m ≤ M := by
  induction path <;> omega

/-- Turn recursive return additions into three running totals. The step
    witness, report and counter process all describe one execution. -/
theorem synchronized {tries windows ranges work : ℕ} (e x : ℕ)
    (visits : Visits f (2^v) d n b st fuel tries windows ranges work) :
    let r := runPublic f n e x b st fuel
    ∃ steps, SourceExecution (fun t => f t = true) n b r.state st steps ∧
      steps.length ≤ r.calls ∧
      ∀ a j m, Timeline f n b d v st fuel steps a j m
        (a+tries) (j+windows) (m+ranges) := by
  induction visits with
  | @done st fuel stop =>
    have same : (runPublic f n e x b st fuel).state = st := by
      rw [runPublic.eq_def]
      cases read : readout st.intervals with
      | some z => rfl
      | none =>
        by_cases small : intervalTotal st.intervals ≤ 3
        · simp [small]
        have zero := (stop.resolve_left (by simp [read])).resolve_left small
        subst fuel
        simp [small]
    exact ⟨[],same.symm,Nat.zero_le _,fun _ _ _ => .done stop⟩
  | @final st k w z read large proof stops =>
    have same : (runPublic f n e x b st (k+1)).state = st := by
      rw [runPublic.eq_def]
      simp only [read,not_le.mpr large,↓reduceIte]
      cases hit : (choose f n b st (k+1)).answer with
      | none => simp
      | some t => simp [not_lt.mpr (stops t hit)]
    exact ⟨[],same.symm,Nat.zero_le _,fun _ _ _ => .last read large proof stops⟩
  | @more st k w z a j m u t read large proof hit pos later ih =>
    let r := choose f n b st (k+1)
    let step := selectedStep n b st r t
    let after := runPublic f n e x b (nextState st step) (k+1-r.calls)
    have spec := choose_spec f n b st (k+1)
    obtain ⟨shape,ok,paid⟩ := spec.2.2.2 t hit
    obtain ⟨tail,exec,depth,forward⟩ := ih
    rw [runPublic.eq_def]
    simp only [read,not_le.mpr large,↓reduceIte,hit,dite_eq_left pos,dite_eq_left paid]
    refine ⟨step::tail,?_,?_,?_⟩
    · change SourceExecution (fun t => f t = true) n b after.state st (step::tail)
      rw [SourceExecution]
      refine ⟨readout_none _ read,pos,shape,spec.2.1,ok,rfl,?_,exec⟩
      exact congrArg (st.queries + ·) spec.2.2.1.symm
    · change (step::tail).length ≤ r.calls+after.calls
      change tail.length ≤ after.calls at depth
      have positive : 0 < r.calls := paid
      rw [List.length_cons]
      omega
    · intro A J M
      refine .next read large proof hit pos ?_
      simpa only [Nat.add_assoc,Nat.add_comm 1 a] using
        forward (A+1) (J+w) (M+(compactChoose f n b st (k+1)).rangeCounts)

theorem timeline_at {a j m A J M : ℕ} {now : State} {tail : List Step}
    (run : Timeline f n b d v st fuel seq a j m A J M)
    (atNow : At st seq now tail) :
    ∃ k i s t, k ≤ fuel ∧ Timeline f n b d v now k tail i s t A J M := by
  induction atNow generalizing fuel a j m with
  | here => exact ⟨_,_,_,_,le_rfl,run⟩
  | later _ ih =>
    cases run with
    | next _ _ _ _ _ rest =>
      obtain ⟨k,i,s,t,le,path⟩ := ih rest
      exact ⟨k,i,s,t,le.trans (Nat.sub_le _ _),path⟩

/-- Every measured range in the selection at this control point has
    a local visit witness, including the final unsuccessful selection. -/
theorem selection_visits {w work : ℕ} {p : Interval} {s : ℤ}
    (act : Choice f (2^v) d n b st fuel w work)
    (quota : fuel ≤ 2000000) (prev : st.previous = some s)
    (one : st.intervals = [p]) :
    ∃ starts, Segments f p.1.toNat p.2.toNat n b
      (ceilDiv (2*(p.2*s-2*b)) n).toNat fuel starts ∧
      w = starts.length ∧ ∀ j ∈ starts, Visited f n b st p.1.toNat p.2.toNat j := by
  have selected := act.2.2.1
  simp only [Selected,prev,one] at selected
  obtain ⟨starts,_,events,_,count,_⟩ := selected
  exact ⟨starts,events,count,fun _ member => .atRange prev one quota events member⟩

/-- The witnesses track the actual report and aggregate counters.
    Each prefix, including the terminal state, has the same local bound. -/
def Route (f : ℤ → Bool) (n e x b initial budget d v : ℕ) (seq : List Step) : Prop :=
  let st := initialState b initial
  let r := runPublic f n e x b st budget
  SourceExecution (fun t => f t = true) n b r.state st seq ∧
  seq.length ≤ r.calls ∧ r.calls ≤ budget ∧ At st seq r.state [] ∧
  (∀ z, r.answer = some z → 0 ≤ z ∧ z < (n:ℤ)) ∧
  (∃ tries windows ranges work,
    Visits f (2^v) d n b st budget tries windows ranges work ∧
    Timeline f n b d v st budget seq 0 0 0 tries windows ranges ∧
    ∀ now tail, At st seq now tail → ∀ a ≤ tries, ∀ j ≤ windows, ∀ m ≤ ranges,
      Local f n b d now tail (stateRow now initial budget a j m
        now.intervals.length (intervalTotal now.intervals))) ∧
  ∀ now tail, At st seq now tail →
    IntervalStorage.Valid d (picture n b now tail) ∧
    ∀ row, Local f n b d now tail row → Row v row

theorem trace_all (h : Size n b d v bits len) (f : ℤ → Bool) (e x initial budget : ℕ)
    (limit : initial+budget ≤ 2000000) :
    ∃ seq, Route f n e x b initial budget d v seq := by
  have large := h.shape.large
  have enough : budget ≤ 2000000 := by omega
  have full := h.full
  have cap := default_capacity h.shape.parameters (by exact_mod_cast full) enough
  obtain ⟨bound,_,tries,windows,ranges,work,visits,attempts,win,_,counts,_⟩ :=
    phase f h.shape full e x initial budget _ enough le_rfl
  obtain ⟨calls,_,charge,_⟩ := bound
  obtain ⟨seq,exec,depth,forward⟩ := synchronized e x visits
  obtain ⟨_,_,each,_⟩ := prefix_cost h.shape.parameters initial budget (by omega)
    _ seq exec (depth.trans calls) charge
  obtain ⟨done,chain⟩ := trace_fits (by omega) h.width.symm.le cap _ _ seq exec
    (charge.trans limit) each (by simp [initialState]) (by simp [initialState])
    (by simp [PriorFits,initialState])
  refine ⟨seq,exec,depth,calls,at_end exec,?_,?_,?_⟩
  · intro z answer
    rcases report_value f n e x b (initialState b initial) budget z answer with single|good
    · have ends := done.endpoints (z,z) (by simp [single])
      have width := h.width
      simp only at ends
      omega
    · exact good
  · refine ⟨tries,windows,ranges,work,visits,?_,?_⟩
    · simpa only [Nat.zero_add] using forward 0 0 0
    intro now tail _ _ ha _ hj _ hm
    exact .counters limit (ha.trans (attempts.trans (Nat.succ_le_succ calls)))
      (hj.trans (win.trans calls)) (hm.trans (counts.trans (Nat.mul_le_mul_right _ calls)))
      le_rfl le_rfl
  · intro now tail step
    obtain ⟨valid,rest⟩ := suffix chain each step
    exact ⟨picture_valid valid,fun _ event => local_row h valid rest event⟩

#print axioms suffix
#print axioms picture_valid
#print axioms domains
#print axioms previous
#print axioms segment_bounds
#print axioms visited_room
#print axioms seed_row
#print axioms local_row
#print axioms at_end
#print axioms monotone
#print axioms synchronized
#print axioms timeline_at
#print axioms selection_visits
#print axioms trace_all

end Cryptopals.LiveTrace
