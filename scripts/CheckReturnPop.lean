import CheckReturnFrame

/-!
The return machine reads only the visible stacks, accumulators and base.
The parents used in the preservation proofs are never arguments of Up.
-/

set_option autoImplicit false

namespace Cryptopals.ReturnPop

open ReturnFrame IntervalWorkspace EuclidCoefficientInvariant EuclidInverseTrace
open ModularArithmetic PaddingFloorSumEuclid47 FixedXor RSAEntry

variable {n d v bits len : ℕ} {j : Job n} {p : Frame}

structure Result where
  adds : List ℕ
  total : ℕ
  parity : List ℕ
  power : ℕ
  base : ℕ
  qs : List ℕ
  pair : ℕ × ℤ × ℤ
  loop : State
  high : List Byte
  low : List Byte

/-- All four stacks can be nonempty when return starts. The leaf
    computes each base case with the ordinary arithmetic operations. -/
def beginReturn (n : ℕ) (p : Frame) : Result :=
  ⟨p.adds,contribution p.i p.m p.s p.t,p.parity,1%n,p.base,p.qs,(p.left,1,0),
    p.loop,[],p.bytes⟩

/-- Mathematical interpretation of a suspension, used only in proofs. -/
def meaning (n : ℕ) (p : Frame) : Result :=
  ⟨p.adds,fastFloorSum p.i p.m p.s p.t,p.parity,powMod p.base p.exponent n,
    p.base,p.qs,RSA.extendedGcd p.left p.right,p.loop,
    fixedBytes p.remaining p.word,p.bytes⟩

structure Returning (j : Job n) (len : ℕ) (r : Result) : Prop where
  floor : ∃ i m s t, Pending j.count j.divisor j.slope j.offset i m s t r.adds ∧
    fastFloorSum i m s t = r.total
  power : ∃ e, Halves j.exponent e r.parity ∧ powMod r.base e n = r.power
  base : r.base = j.base.val
  pair : ∃ i k, IntegerEuclid.Pending j.left j.right i k r.qs ∧
    RSA.extendedGcd i k = r.pair
  loop : r.loop = terminal (initial j.value j.modulus)
  bytes : ∃ k y, IntegerBoundary.Pending len j.word k y r.low ∧
    fixedBytes k y = r.high

variable {r u : Result}

theorem leaf_values (ad : Admitted d v bits len j) (here : Tracked j len p)
    (leaf : Leaf p) : beginReturn n p = meaning n p := by
  obtain ⟨zero,exp,right,_,count⟩ := leaf
  have pos := divisor_pos ad here
  have floor : fastFloorSum p.i p.m p.s p.t = contribution p.i p.m p.s p.t := by
    rw [fastFloorSum,dite_eq_right pos.ne']
    simp only [zero,ite_true,Nat.add_zero,contribution]
  unfold beginReturn meaning
  rw [floor,exp,right,count,powMod,RSA.extendedGcd]
  simp [fixedBytes]

theorem leaf_return (ad : Admitted d v bits len j) (here : Tracked j len p)
    (leaf : Leaf p) : Returning j len (beginReturn n p) := by
  rw [leaf_values ad here leaf]
  have eq := (loop_suffix here.loop).1
  rw [terminal,dite_eq_left leaf.2.2.2.1] at eq
  exact ⟨⟨_,_,_,_,here.floor,rfl⟩,⟨_,here.power,rfl⟩,here.base,
    ⟨_,_,here.pair,rfl⟩,eq,⟨_,_,here.bytes,rfl⟩⟩

theorem return_witness (h : Returning j len r) : ∃ p, Tracked j len p ∧ meaning n p = r := by
  obtain ⟨⟨i,m,s,t,floor,ft⟩,⟨e,exp,pow⟩,base,⟨l,k,pair,eu⟩,loop,⟨c,y,bytes,high⟩⟩ := h
  let p : Frame := ⟨i,m,s,t,r.adds,e,r.base,r.parity,l,k,r.qs,r.loop,c,y,r.low⟩
  have mem : r.loop ∈ trace (initial j.value j.modulus) := by rw [loop]; exact terminal_member _
  refine ⟨p,⟨floor,exp,base,pair,mem,bytes⟩,?_⟩
  dsimp only [meaning,p]
  rw [ft,pow,eu,high]

def square (n a z bit : ℕ) :=
  let y := z*z%n
  if bit = 0 then y else y*(a%n)%n

def combine (q : ℕ) (p : ℕ × ℤ × ℤ) := (p.1,p.2.2,p.2.1-(q:ℤ)*p.2.2)

inductive Up (n : ℕ) (r : Result) : Result → Prop
  | floor {a : ℕ} {xs : List ℕ} (stack : r.adds = a::xs) :
      Up n r {r with adds := xs, total := a+r.total}
  | power {a : ℕ} {xs : List ℕ} (stack : r.parity = a::xs) :
      Up n r {r with parity := xs, power := square n r.base r.power a}
  | pair {q : ℕ} {xs : List ℕ} (stack : r.qs = q::xs) :
      Up n r {r with qs := xs, pair := combine q r.pair}
  | byte {b : Byte} {xs : List Byte} (stack : r.low = b::xs) :
      Up n r {r with low := xs, high := r.high ++ [b]}

theorem pop_floor {i m s t a : ℕ} {xs : List ℕ} (ad : Admitted d v bits len j)
    (path : Pending j.count j.divisor j.slope j.offset i m s t (a::xs)) :
    ∃ c k z y, Pending j.count j.divisor j.slope j.offset c k z y xs ∧
      fastFloorSum c k z y = a+fastFloorSum i m s t := by
  cases path with
  | next prev nz =>
    have pos := (ad.box.descendant (IntervalWorkspace.suspended ad.box prev).1).pos
    refine ⟨_,_,_,_,prev,?_⟩
    rw [fastFloorSum,dite_eq_right pos.ne']
    simp only [ite_eq_right nz.ne',contribution]

theorem pop_power {e i a base : ℕ} {xs : List ℕ} (path : Halves e i (a::xs)) :
    ∃ k, Halves e k xs ∧ powMod base k n = square n base (powMod base i n) a := by
  cases path with
  | next prev nz =>
    refine ⟨_,prev,?_⟩
    rw [powMod,dite_eq_right nz.ne']
    rfl

theorem pop_pair {i m x y q : ℕ} {xs : List ℕ}
    (path : IntegerEuclid.Pending x y i m (q::xs)) :
    ∃ l k, IntegerEuclid.Pending x y l k xs ∧
      RSA.extendedGcd l k = combine q (RSA.extendedGcd i m) := by
  cases path with
  | next prev nz =>
    refine ⟨_,_,prev,?_⟩
    rw [RSA.extendedGcd,dite_eq_right nz.ne']
    rfl

theorem pop_byte {k x y : ℕ} {b : Byte} {xs : List Byte}
    (path : IntegerBoundary.Pending len x k y (b::xs)) :
    ∃ c z, IntegerBoundary.Pending len x c z xs ∧ fixedBytes c z = fixedBytes k y ++ [b] := by
  cases path with
  | next prev => exact ⟨_,_,prev,rfl⟩

theorem returning_up (ad : Admitted d v bits len j) (here : Returning j len r)
    (step : Up n r u) : Returning j len u := by
  cases step with
  | floor stack =>
    obtain ⟨i,m,s,t,path,eq⟩ := here.floor
    rw [stack] at path
    refine {here with floor := ?_}
    dsimp only
    rw [← eq]
    exact pop_floor ad path
  | power stack =>
    obtain ⟨i,path,eq⟩ := here.power
    rw [stack] at path
    refine {here with power := ?_}
    dsimp only
    rw [← eq]
    exact pop_power path
  | pair stack =>
    obtain ⟨i,m,path,eq⟩ := here.pair
    rw [stack] at path
    refine {here with pair := ?_}
    dsimp only
    rw [← eq]
    exact pop_pair path
  | byte stack =>
    obtain ⟨k,y,path,eq⟩ := here.bytes
    rw [stack] at path
    refine {here with bytes := ?_}
    dsimp only
    rw [← eq]
    exact pop_byte path

def count (r : Result) := r.adds.length+r.parity.length+r.qs.length+r.low.length

def Done (r : Result) := r.adds = [] ∧ r.parity = [] ∧ r.qs = [] ∧ r.low = []

theorem consumed (step : Up n r u) : count u + 1 = count r := by
  cases step <;> rename_i stack <;> simp only [count,stack,List.length_cons] <;> omega

theorem up_progress (n : ℕ) (r : Result) : Done r ∨ ∃ u, Up n r u := by
  cases a : r.adds with
  | cons _ _ => exact .inr ⟨_,.floor a⟩
  | nil =>
    cases b : r.parity with
    | cons _ _ => exact .inr ⟨_,.power b⟩
    | nil =>
      cases c : r.qs with
      | cons _ _ => exact .inr ⟨_,.pair c⟩
      | nil =>
        cases d : r.low with
        | cons _ _ => exact .inr ⟨_,.byte d⟩
        | nil => exact .inl ⟨a,b,c,d⟩

theorem up_finish (n : ℕ) (r : Result) : ∃ t, Path (Up n) r t ∧ Done t := by
  rcases up_progress n r with done|⟨u,step⟩
  · exact ⟨r,.here _,done⟩
  obtain ⟨t,path,done⟩ := up_finish n u
  exact ⟨t,.step step path,done⟩
termination_by count r
decreasing_by have := consumed step; omega

def answer (j : Job n) (len : ℕ) : Result :=
  ⟨[],fastFloorSum j.count j.divisor j.slope j.offset,[],
    powMod j.base.val j.exponent n,j.base.val,[],RSA.extendedGcd j.left j.right,
    terminal (initial j.value j.modulus),fixedBytes len j.word,[]⟩

/-- All interleavings give exactly the same completed data. -/
theorem exact_result (ad : Admitted d v bits len j) (here : Returning j len r)
    (done : Done r) : r = answer j len := by
  obtain ⟨da,dp,dq,db⟩ := done
  obtain ⟨⟨i,m,s,t,floor,ft⟩,⟨e,exp,pow⟩,base,⟨l,k,pair,eu⟩,loop,⟨c,y,bytes,high⟩⟩ := here
  have total := (IntervalWorkspace.suspended ad.box floor).2.2.2
  have power := (power_return exp r.base n).2
  have coeff := IntegerEuclid.restore_pair pair
  have word := (IntegerBoundary.pending_bytes ad.word bytes).2.2.1
  rw [da,List.sum_nil,Nat.zero_add,ft] at total
  rw [dp,restorePower,pow,base] at power
  rw [dq,IntegerEuclid.restore,eu] at coeff
  rw [db,List.append_nil,high] at word
  unfold answer
  have same : r = ⟨r.adds,r.total,r.parity,r.power,r.base,r.qs,r.pair,r.loop,r.high,r.low⟩ := rfl
  rw [da,dp,dq,db,total,power,coeff,word,base,loop] at same
  exact same

theorem complete (ad : Admitted d v bits len j) (here : Tracked j len p) :
    ∃ q, Path Down p q ∧ Leaf q ∧ Path (Up n) (beginReturn n q) (answer j len) := by
  obtain ⟨q,down,leaf⟩ := down_finish ad here
  have tracked := path_preserves (P := Tracked j len) tracked_down down here
  have first := leaf_return ad tracked leaf
  obtain ⟨u,up,done⟩ := up_finish n (beginReturn n q)
  have last := path_preserves (P := Returning j len) (returning_up ad) up first
  exact ⟨q,down,leaf,exact_result ad last done ▸ up⟩

#print axioms leaf_values
#print axioms leaf_return
#print axioms return_witness
#print axioms pop_floor
#print axioms pop_power
#print axioms pop_pair
#print axioms pop_byte
#print axioms returning_up
#print axioms consumed
#print axioms up_progress
#print axioms up_finish
#print axioms exact_result
#print axioms complete

end Cryptopals.ReturnPop
