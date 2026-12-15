import CheckLiveTrace
import CheckLiveBoundary

/-! A fixed layout for the non-diagnostic mathematical computation.
    Witnesses and execution histories are indices of propositions.
    Only the data in a Machine are stored. -/

set_option autoImplicit false

namespace Cryptopals.LiveWhole

open LiveBank LiveBoundary LiveTrace CoprimePrefix IntegerBudget IntegerWorkspace
open PaddingFactorRecovery48 PaddingIntervals PaddingSourceController
open PaddingPublicEarlyController47 PaddingOracleSourceTrace LiveRefinement
open PaddingPublicIntervalReadout47 IntervalArithmetic

variable {n b d v bits len e x quota budget initial cost spaceBits : ℕ}
variable {st : State} {seq : List Step} {f : ℤ → Bool} {row : List ℤ}

/-- Caller-owned values. Premises are positions, arithmetic inputs and
    branch conditions. The factors themselves need no supplied ordering. -/
inductive Outer (n b d bits len : ℕ) : List ℤ → Prop
  | context {e x a y quota u fuel : ℕ}
      (exp : e < 2^bits) (input : x < n) (arg : a < n) (comparison : y < n)
      (cap : quota ≤ 2000000) (remaining : u+fuel ≤ quota) :
      Outer n b d bits len (environment n b d bits len e x a y quota u fuel)
  | prefixAt {p q t k quota : ℕ} {accept : ℕ → Bool}
      (product : n = p*q) (hp : p.Prime) (hq : q.Prime)
      (cap : quota ≤ 2000000) (first : First n quota accept k) (time : t ≤ k) :
      Outer n b d bits len (entry n quota t)
  | guard {x : ℕ} (input : x < n) : Outer n b d bits len (guardRow n x)
  | alternate {x : ℕ} (e : ℕ) (input : x < n)
      (positive : 0 < x) (proper : 1 < factorFromResidue x n) :
      Outer n b d bits len (alternateRow n e x)
  | result {a y : ℕ} (e : ℕ) (arg : a < n) (value : y < n) :
      Outer n b d bits len (output n e a y)
  | copying {x y k left acc byte : ℕ}
      (value : x < 256^len) (current : y < 256^left) (count : left ≤ len)
      (data : acc < 256^k) (digit : byte < 256) (step : k < len) :
      Outer n b d bits len (transfer len left x y acc byte)

theorem outer_row (h : Size n b d v bits len) (ev : Outer n b d bits len row) :
    Row v row := by
  cases ev with
  | context exp input arg comparison cap remaining =>
    exact environment_row h exp input arg comparison cap remaining
  | @prefixAt p q t k quota accept product hp hq cap first time =>
    rcases le_total p q with order|order
    · subst n
      exact (entry_row h hp hq order cap first time).2.2
    · rw [Nat.mul_comm] at product
      subst n
      exact (entry_row h hq hp order cap first time).2.2
  | guard input => exact guard_row h input
  | alternate e input positive proper => exact (alternate_row h input positive proper e).2.2
  | result e arg value => exact output_row h arg value e
  | copying value current count data digit step =>
    exact transfer_row h value current count data digit step

def Origin (f : ℤ → Bool) (n b d bits len : ℕ) (st : State) (seq : List Step)
    (xs : List ℤ) := Outer n b d bits len xs ∨ Local f n b d st seq xs

/-- External calls can take any signed field belonging to a live group.
    The answer is a single bit, independent of the argument's origin. -/
def Around (f : ℤ → Bool) (n b d bits len : ℕ) (st : State) (seq : List Step)
    (xs : List ℤ) := Origin f n b d bits len st seq xs ∨
    ∃ ys s x e answer, Origin f n b d bits len st seq ys ∧ s ∈ ys ∧
      x < n ∧ e < 2^bits ∧ xs = call n e x s answer

theorem around_row (h : Size n b d v bits len)
    (locals : ∀ xs, Local f n b d st seq xs → Row v xs)
    (ev : Around f n b d bits len st seq row) : Row v row := by
  have source : ∀ xs, Origin f n b d bits len st seq xs → Row v xs :=
    fun xs valid => valid.elim (outer_row h) (locals xs)
  rcases ev with event|⟨ys,s,x,e,answer,event,member,input,_,rfl⟩
  · exact source _ event
  · exact (call_row h input ((source ys event).2 s member) e answer).2

/-- Fixed destinations. Allowing an operation to use any destination
    is conservative. All groups may be populated at once. -/
inductive Slot
  | context | entry | callback | result | bytes | control
  | candidates | seed | scan | band | split | refinement

def layout : List Slot :=
  [.context,.entry,.callback,.result,.bytes,.control,
    .candidates,.seed,.scan,.band,.split,.refinement]

theorem layout_complete (s : Slot) : s ∈ layout := by
  cases s <;> simp [layout]

theorem layout_unique : layout.Nodup := by
  simp [layout]

/-- A suspension may interrupt an arithmetic operation or leave it idle.
    A slot has no presupposed length, field width or representation. -/
inductive InUse (f : ℤ → Bool) (n b d v bits len : ℕ) (st : State) (seq : List Step) :
    Machine → Prop
  | load (pc : Fin 256) (rows : Slot → List ℤ) {data : Payload}
      (payload : Suspension n b d v bits len (picture n b st seq) data ∨
        ∃ value, data = idle (picture n b st seq) len value)
      (sources : ∀ i, Around f n b d bits len st seq (rows i)) :
      InUse f n b d v bits len st seq ⟨data,pc,layout.map rows⟩

theorem in_use (h : Size n b d v bits len)
    (lists : IntervalStorage.Valid d (picture n b st seq))
    (locals : ∀ xs, Local f n b d st seq xs → Row v xs)
    {m : Machine} (atPoint : InUse f n b d v bits len st seq m) :
    LiveBank.Valid d v bits len m ∧ encode d v bits len m < 2^space d v bits len := by
  suffices ready : LiveBank.Valid d v bits len m from ⟨ready,machine_fits ready⟩
  cases atPoint with
  | load pc rows payload sources =>
    constructor
    · rcases payload with run|⟨value,rfl⟩
      · exact suspended h lists run
      · exact idle_ready lists value
    · simp [layout]
    · intro xs member
      obtain ⟨i,_,rfl⟩ := List.mem_map.mp member
      exact around_row h locals (sources i)

/-- No destination disappears when the slot function is serialized. -/
theorem layout_inj {rows rows' : Slot → List ℤ}
    (h : layout.map rows = layout.map rows') : rows = rows' := by
  funext i
  exact List.map_inj_left.mp h i (layout_complete i)

def CoveredAt (f : ℤ → Bool) (n b d v bits len : ℕ) (st : State) (seq : List Step) :=
  ∀ m, InUse f n b d v bits len st seq m →
    LiveBank.Valid d v bits len m ∧ encode d v bits len m < 2^space d v bits len

/-- A concrete resident image at every actual prefix, even when no
    subroutine is active. It holds the controller's running counts. -/
def resident (n b len : ℕ) (st : State) (seq : List Step)
    (initial budget tries windows ranges : ℕ) : Machine :=
  let counts := stateRow st initial budget tries windows ranges
    st.intervals.length (intervalTotal st.intervals)
  ⟨idle (picture n b st seq) len 0,0,
    layout.map (fun i => match i with | .control => counts | _ => [])⟩

theorem resident_live {tries windows ranges : ℕ}
    (present : Local f n b d st seq (stateRow st initial budget tries windows ranges
      st.intervals.length (intervalTotal st.intervals))) :
    InUse f n b d v bits len st seq
      (resident n b len st seq initial budget tries windows ranges) := by
  unfold resident
  refine .load _ _ (.inr ⟨0,rfl⟩) ?_
  intro i
  refine .inl (.inr ?_)
  cases i <;> first | exact present | exact .empty

def During (f : ℤ → Bool) (n e x b d v bits len initial budget : ℕ) :=
  ∃ seq, Route f n e x b initial budget d v seq ∧
    (∀ now tail, At (initialState b initial) seq now tail →
      CoveredAt f n b d v bits len now tail) ∧
    ∃ tries windows ranges work,
      Visits f (2^v) d n b (initialState b initial) budget tries windows ranges work ∧
      ∀ now tail, At (initialState b initial) seq now tail →
        ∃ k i s t, k ≤ budget ∧ Timeline f n b d v now k tail i s t tries windows ranges ∧
        let p := resident n b len now tail initial budget i s t
        InUse f n b d v bits len now tail p ∧ encode d v bits len p < 2^space d v bits len

theorem during (h : Size n b d v bits len) (f : ℤ → Bool) (e x initial budget : ℕ)
    (limit : initial+budget ≤ 2000000) : During f n e x b d v bits len initial budget := by
  obtain ⟨steps,route⟩ := trace_all h f e x initial budget limit
  refine ⟨steps,route,?_⟩
  obtain ⟨_,_,_,_,_,⟨tries,windows,ranges,work,visits,path,seen⟩,atStep⟩ := route
  have every : ∀ now tail, At (initialState b initial) steps now tail →
      CoveredAt f n b d v bits len now tail := by
    intro now tail atNow m ev
    obtain ⟨store,locals⟩ := atStep now tail atNow
    exact in_use h store locals ev
  refine ⟨every,tries,windows,ranges,work,visits,?_⟩
  intro now tail atNow
  obtain ⟨k,i,s,t,le,rest⟩ := timeline_at path atNow
  obtain ⟨hi,hs,ht⟩ := LiveTrace.monotone rest
  have live := resident_live (bits := bits) (len := len) (v := v)
    (seen now tail atNow i hi s hs t ht)
  exact ⟨k,i,s,t,le,rest,live,(every now tail atNow _ live).2⟩

/-- Entry and early-return cases need no successful selection. A
    zero-length execution supplies an empty suffix for every initial count. -/
theorem before (h : Size n b d v bits len) (f : ℤ → Bool)
    (limit : initial ≤ 2000000) :
    CoveredAt f n b d v bits len (initialState b initial) [] := by
  obtain ⟨steps,route,all,_⟩ := during h f 0 0 initial 0 limit
  have zero := route.2.1.trans route.2.2.1
  have nil : steps = [] := List.eq_nil_of_length_eq_zero (Nat.eq_zero_of_le_zero zero)
  subst steps
  exact all _ _ (.here _ _)

def Guaranteed (n e x b d v bits len quota cost spaceBits : ℕ) : Prop :=
  AllCases n e x b d v bits len quota cost ∧ space d v bits len = spaceBits ∧
  (∀ p q, LiveBank.Valid d v bits len p → LiveBank.Valid d v bits len q →
    encode d v bits len p = encode d v bits len q → p = q) ∧
  (∀ f initial, initial ≤ quota → CoveredAt f n b d v bits len (initialState b initial) []) ∧
  ∀ f y initial budget, initial+budget ≤ quota → During f n e y b d v bits len initial budget

theorem guaranteed (h : Size n b d v bits len) (cap : quota ≤ 2000000)
    (arithmetic : AllCases n e x b d v bits len quota cost)
    (amount : space d v bits len = spaceBits) :
    Guaranteed n e x b d v bits len quota cost spaceBits :=
  ⟨arithmetic,amount,fun _ _ hp hq => machine_inj h.positive hp hq,
    fun f _ le => before h f (le.trans cap),
    fun f y u k le => during h f e y u k (le.trans cap)⟩

variable {p q : ℕ}

theorem whole256 (hp : p.Prime) (hq : q.Prime)
    (size : 2^255 ≤ p*q ∧ p*q < 2^256) (exp : e < 2^256) (canonical : x < p*q)
    (limit : quota ≤ 2000000) :
    Guaranteed (p*q) e x (2^240) 242 263 256 32 quota 11154529134748856707 1194310 :=
  guaranteed (size256 size) limit (width256 hp hq size exp canonical limit) (by decide +kernel)

set_option exponentiation.threshold 800 in
theorem whole768 (hp : p.Prime) (hq : q.Prime)
    (size : 2^767 ≤ p*q ∧ p*q < 2^768) (exp : e < 2^768) (canonical : x < p*q)
    (limit : quota ≤ 2000000) :
    Guaranteed (p*q) e x (2^752) 754 775 768 96 quota 936200794564379502723 6752070 :=
  guaranteed (size768 size) limit (width768 hp hq size exp canonical limit) (by decide +kernel)

#print axioms outer_row
#print axioms around_row
#print axioms layout_complete
#print axioms layout_unique
#print axioms in_use
#print axioms layout_inj
#print axioms resident_live
#print axioms during
#print axioms before
#print axioms guaranteed
#print axioms whole256
#print axioms whole768

end Cryptopals.LiveWhole
