import CheckIntervalVisits

/-!
One arithmetic ledger for the interval phase. Every observation is
charged against the same remaining budget. The external Boolean function
is a parameter, and calls to it are reported as a separate resource.
-/

set_option autoImplicit false

namespace Cryptopals.IntervalBudget

open PaddingIntervals PaddingOracleSourceTrace PaddingSourceController
open PaddingPublicEarlyController47 PaddingPublicCandidateReadout47
open PaddingPublicIntervalReadout47
open IntervalGrowth IntervalArithmetic IntervalStorage IntervalBitCost
open IntervalPrimitives IntervalVisits

/-- An unsigned floor-sum register. The rest of the ledger reserves one
    more bit for signed operands, using the same operation price table. -/
def reg (v : ℕ) := 3*v+2

def floorAllowance (d v q : ℕ) :=
  q * (d*(8*d)) * (7*reg v + 19*(reg v)^2)

/-- A state examination tests equality, the total and the fuel. Each
    endpoint contributes a clamp, then each interval an increment,
    subtraction and sum. Each selection reserves three products and a
    ceiling division for initial bounds, four linear setup operations
    and eight guard and counter updates. The final pass repeats two
    clamps and a length computation, then at most three offset and
    canonicality checks. A skipped check retains its reserved slot. -/
def bookkeeping (w rows states attempts last : ℕ) :=
  rows*(5*w) + states*(3*w) + attempts*fee w 12 3 1 + last*(4*w) + 6*w

def fixedAllowance (w q : ℕ) := bookkeeping w ((q+1)*185) (q+1) (q+1) 185

def finishPrice (w n e x : ℕ) (r : EarlyReport) :=
  if r.powers = 0 then 0 else checkCost w n e x (intervalCandidateList n r.state.intervals)

theorem finish_le {w bits n e x : ℕ} {r : EarlyReport}
    (exactChecks : FinalCheck w bits n e x r) (cap : r.powers ≤ 3) :
    finishPrice w n e x r ≤ 3*(powerCeiling w bits + 2*w) := by
  unfold finishPrice
  split
  · exact Nat.zero_le _
  · rename_i nonzero
    have checks := exactChecks.resolve_left nonzero
    exact checks.2.2.2.trans (Nat.mul_le_mul_right _ cap)

theorem bookkeeping_le {w rows states attempts last q : ℕ}
    (a : rows ≤ (q+1)*185) (b : states ≤ q+1)
    (c : attempts ≤ q+1) (d : last ≤ 185) :
    bookkeeping w rows states attempts last ≤ fixedAllowance w q :=
  Nat.add_le_add (Nat.add_le_add (Nat.add_le_add (Nat.add_le_add
    (Nat.mul_le_mul_right _ a) (Nat.mul_le_mul_right _ b))
    (Nat.mul_le_mul_right _ c)) (Nat.mul_le_mul_right _ d)) le_rfl

/-- A single total over all five categories. The exponent bound is a
    parameter so a shorter exponent need not pay for unused high bits. -/
def allowance (d v bits q : ℕ) :=
  let w := reg v+1
  floorAllowance d v q + selectionBudget w d q + refinementBudget w q +
    fixedAllowance w q + 3*(powerCeiling w bits + 2*w)

theorem allowance_mono {p q : ℕ} (d v bits : ℕ) (le : p ≤ q) :
    allowance d v bits p ≤ allowance d v bits q := by
  have next := Nat.succ_le_succ le
  have f : floorAllowance d v p ≤ floorAllowance d v q :=
    Nat.mul_le_mul_right _ (Nat.mul_le_mul_right _ le)
  have s : selectionBudget (reg v+1) d p ≤ selectionBudget (reg v+1) d q :=
    Nat.add_le_add (Nat.add_le_add (Nat.mul_le_mul_right _ next) (Nat.mul_le_mul_right _ le))
      (Nat.mul_le_mul_right _ le)
  have r : refinementBudget (reg v+1) p ≤ refinementBudget (reg v+1) q :=
    Nat.mul_le_mul_right _ (Nat.mul_le_mul_right _ le)
  have a : fixedAllowance (reg v+1) p ≤ fixedAllowance (reg v+1) q :=
    bookkeeping_le (Nat.mul_le_mul_right _ next) next next le_rfl
  exact Nat.add_le_add (Nat.add_le_add (Nat.add_le_add (Nat.add_le_add f s) r) a) le_rfl

def invoice (v n e x b : ℕ) (st : State) (r : EarlyReport) (seq : List Step)
    (attempts selected : ℕ) (chunks : List (ℕ × ℕ)) :=
  let w := reg v+1
  (chunks.map (fun p => charge (reg v) p.1 p.2)).sum + selected +
    refineCost w n b st seq +
    bookkeeping w (inputRows st seq + r.state.intervals.length)
      (seq.length+1) attempts r.state.intervals.length +
    finishPrice w n e x r

/-- All charges refer to the same f, initial state and result. The
    selection trace can end one attempt after the last refinement. -/
def Costed (f : ℤ → Bool) (n e x b initial budget d v bits : ℕ) : Prop :=
  let st := initialState b initial
  let r := runPublic f n e x b st budget
  let w := reg v+1
  r.calls ≤ budget ∧ r.state.queries ≤ initial+budget ∧
  Fits d r.state ∧ FinalCheck w bits n e x r ∧
  (∀ a : Fin n, ∃ depth, PowerTrace w a.val n e depth (powerCost w e) ∧ depth ≤ bits+1) ∧
  ∃ seq attempts windows ranges work selected,
    SourceExecution (fun t => f t = true) n b r.state st seq ∧
    seq.length ≤ r.calls ∧ TraceFits d n b st seq ∧ RowsFit n b st seq ∧
    Visits f (2^v) d n b st budget attempts windows ranges work ∧
    SelectionTrace f w n b st budget selected ∧
    attempts ≤ r.calls+1 ∧ windows ≤ r.calls ∧
    ∀ chunks : List (ℕ × ℕ), (chunks.map Prod.fst).sum = work →
      invoice v n e x b st r seq attempts selected chunks ≤ allowance d v bits budget

theorem costed {n e x b initial budget d v bits cap : ℕ} {f : ℤ → Bool}
    (h : Profile (2^v) d n b) (full : 32768*b ≤ n) (room : 4*b ≤ 2^d)
    (wide : n*n < 2^(reg v+1)) (exp : e < 2^bits)
    (limit : initial+budget ≤ 2000000)
    (run : Phase f n e x b initial budget d v cap) :
    Costed f n e x b initial budget d v bits := by
  have large := h.large
  have pn : 0 < n := by omega
  let st := initialState b initial
  let r := runPublic f n e x b st budget
  let w := reg v+1
  obtain ⟨bounded,_,attempts,windows,ranges,work,visits,tries,wins,_,_,frames,_⟩ := run
  have calls : r.calls ≤ budget := bounded.1
  have terminal := final_check pn wide exp f x b st budget
  have finish := finish_le terminal bounded.2.1
  obtain ⟨fits,seq,exec,len,chain,rows,refinePrice,count⟩ :=
    refinements h.parameters full room limit bounded w
  have maxTries := tries.trans (Nat.succ_le_succ calls)
  have maxWindows := wins.trans calls
  obtain ⟨selected,trace,price⟩ := charged_selection h visits maxTries maxWindows w
  have admin := bookkeeping_le (w := w) count (Nat.succ_le_succ (len.trans calls)) maxTries fits.size
  refine ⟨calls,bounded.2.2.1,fits,terminal,fun a => (power_trace pn wide exp a).1,
    seq,attempts,windows,ranges,work,selected,exec,len,chain,rows,visits,trace,tries,wins,?_⟩
  intro parts sum
  have floor := partition_price (reg v) parts
  rw [sum] at floor
  have actual := frames.trans (Nat.mul_le_mul_right _ maxWindows)
  have euclid := floor.trans (Nat.mul_le_mul_right _ actual)
  exact Nat.add_le_add (Nat.add_le_add (Nat.add_le_add (Nat.add_le_add euclid price)
    refinePrice) admin) finish

theorem power_room {n a w : ℕ} (size : n < 2^a) (room : a+a ≤ w) :
    n*n < 2^w := by
  apply lt_of_lt_of_le _ (Nat.pow_le_pow_right (by decide : 0 < 2) room)
  rw [pow_add]
  exact (Nat.mul_le_mul_right n size.le).trans_lt
    (Nat.mul_lt_mul_of_pos_left size (by positivity))

/-- The measured arithmetic fits in the declared total with an arbitrary
    canonical comparison value. No success premise is used. -/
def Certified (f : ℤ → Bool) (n e x b initial budget d v bits cap : ℕ) : Prop :=
  Costed f n e x b initial budget d v bits ∧
  allowance d v bits budget ≤ cap ∧
  n*n < 2^reg v ∧ x < 2^reg v ∧ e < 2^reg v ∧
  32*b*b+1 < 2^reg v ∧ 185*2^d < 2^reg v ∧
  2^v*2^v+2^v+1 < 2^reg v

theorem certified256 (f : ℤ → Bool) (n e x : ℕ)
    (size : 2^255 ≤ n ∧ n < 2^256) (exp : e < 2^256) (canonical : x < n)
    (initial budget : ℕ) (limit : initial+budget ≤ 2000000) :
    Certified f n e x (2^240) initial budget 242 263 256 11150119243806325464 := by
  have p := phase256 f n e x size initial budget (by omega)
  have h : Profile (2^263) 242 n (2^240) := by constructor <;> omega
  have le : allowance 242 263 256 2000000 = 11150119243806325464 := by decide +kernel
  have bound := allowance_mono 242 263 256 (show budget ≤ 2000000 by omega)
  exact ⟨costed h (by omega) (by omega) (power_room size.2 (by decide)) exp limit p,
    bound.trans le.le,power_room size.2 (by decide),by unfold reg; omega,by unfold reg; omega,
    by decide +kernel,by decide +kernel,by decide +kernel⟩

theorem certified768 (f : ℤ → Bool) (n e x : ℕ)
    (size : 2^767 ≤ n ∧ n < 2^768) (exp : e < 2^768) (canonical : x < n)
    (initial budget : ℕ) (limit : initial+budget ≤ 2000000) :
    Certified f n e x (2^752) initial budget 754 775 768 936086236947226951896 := by
  have p := phase768 f n e x size initial budget (by omega)
  have h : Profile (2^775) 754 n (2^752) := by constructor <;> omega
  have le : allowance 754 775 768 2000000 = 936086236947226951896 := by decide +kernel
  have bound := allowance_mono 754 775 768 (show budget ≤ 2000000 by omega)
  exact ⟨costed h (by omega) (by omega) (power_room size.2 (by decide)) exp limit p,
    bound.trans le.le,power_room size.2 (by decide),by unfold reg; omega,by unfold reg; omega,
    by decide +kernel,by decide +kernel,by decide +kernel⟩

#print axioms finish_le
#print axioms bookkeeping_le
#print axioms allowance_mono
#print axioms costed
#print axioms power_room
#print axioms certified256
#print axioms certified768

end Cryptopals.IntervalBudget
