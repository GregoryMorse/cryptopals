import CheckLiveBank

/-!
Five independent arithmetic evaluations can use the same storage. A
transition acts on a single component and preserves the other four.
The root arguments index proofs. The current frame needs no parent link.
-/

set_option autoImplicit false

namespace Cryptopals.ReturnFrame

open IntervalWorkspace IntervalArithmetic EuclidCoefficientInvariant EuclidInverseTrace
open FixedXor LiveBank

variable {n b d v bits len : ℕ}

structure Job (n : ℕ) where
  count : ℕ
  divisor : ℕ
  slope : ℕ
  offset : ℕ
  exponent : ℕ
  base : Fin n
  input : ℕ
  left : ℕ
  right : ℕ
  value : ℕ
  modulus : ℕ
  word : ℕ

structure Admitted (d v bits len : ℕ) (j : Job n) : Prop where
  box : Box (2^v) j.count j.divisor j.slope j.offset
  narrow : j.divisor < 2^d
  exp : j.exponent < 2^bits
  input : j.input < n
  left : j.left < 2^bits
  right : j.right < 2^bits
  value : j.value < 2^bits
  pos : 0 < j.modulus
  modulus : j.modulus < 2^bits
  word : j.word < 256^len

structure Frame where
  i : ℕ
  m : ℕ
  s : ℕ
  t : ℕ
  adds : List ℕ
  exponent : ℕ
  base : ℕ
  parity : List ℕ
  left : ℕ
  right : ℕ
  qs : List ℕ
  loop : State
  remaining : ℕ
  word : ℕ
  bytes : List Byte

def start (j : Job n) (len : ℕ) : Frame :=
  ⟨j.count,j.divisor,j.slope,j.offset,[],j.exponent,j.base,[],j.left,j.right,[],
    initial j.value j.modulus,len,j.word,[]⟩

structure Tracked (j : Job n) (len : ℕ) (p : Frame) : Prop where
  floor : Pending j.count j.divisor j.slope j.offset p.i p.m p.s p.t p.adds
  power : Halves j.exponent p.exponent p.parity
  base : p.base = j.base.val
  pair : IntegerEuclid.Pending j.left j.right p.left p.right p.qs
  loop : p.loop ∈ trace (initial j.value j.modulus)
  bytes : IntegerBoundary.Pending len j.word p.remaining p.word p.bytes

variable {j : Job n} {p q : Frame}

theorem start_tracked (j : Job n) (len : ℕ) : Tracked j len (start j len) :=
  ⟨.start,.start,rfl,.start,trace_initial _,.start⟩

/-- Membership propagates through a loop step, and the final loop
    result is independent of which interruption we resume from. -/
theorem loop_suffix {a s : State} (mem : s ∈ trace a) :
    terminal s = terminal a ∧ ∀ t ∈ trace s, t ∈ trace a := by
  induction a using trace.induct with
  | case1 a zero =>
    rw [trace,dite_eq_left zero] at mem
    have eq := List.mem_singleton.mp mem
    subst s
    exact ⟨rfl,fun _ h => h⟩
  | case2 a nz ih =>
    rw [trace,dite_eq_right nz] at mem
    rcases List.mem_cons.mp mem with rfl|later
    · exact ⟨rfl,fun _ h => h⟩
    obtain ⟨eq,tail⟩ := ih later
    refine ⟨?_,?_⟩
    · conv => rhs; rw [terminal,dite_eq_right nz]
      exact eq
    · intro t h
      rw [trace,dite_eq_right nz]
      exact List.mem_cons_of_mem _ (tail t h)

def descendFloor (p : Frame) : Frame :=
  let z := p.s%p.m*p.i + p.t%p.m
  {p with i := z/p.m, m := p.s%p.m, s := p.m, t := z%p.m,
          adds := contribution p.i p.m p.s p.t :: p.adds}

def descendPower (p : Frame) : Frame :=
  {p with exponent := p.exponent/2, parity := p.exponent%2 :: p.parity}

def descendPair (p : Frame) : Frame :=
  {p with left := p.right, right := p.left%p.right, qs := p.left/p.right :: p.qs}

def descendByte (p : Frame) : Frame :=
  {p with remaining := p.remaining-1, word := p.word/256,
          bytes := BitVec.ofNat 8 p.word :: p.bytes}

inductive Down (p : Frame) : Frame → Prop
  | floor (pos : 0 < p.s%p.m) : Down p (descendFloor p)
  | power (pos : 0 < p.exponent) : Down p (descendPower p)
  | pair (pos : 0 < p.right) : Down p (descendPair p)
  | loop (pos : 0 < p.loop.r) : Down p {p with loop := next p.loop}
  | byte (pos : 0 < p.remaining) : Down p (descendByte p)

theorem tracked_down (here : Tracked j len p) (step : Down p q) : Tracked j len q := by
  cases step with
  | floor nz => exact {here with floor := .next here.floor nz}
  | power nz => exact {here with power := .next here.power nz}
  | pair nz => exact {here with pair := .next here.pair nz}
  | loop nz =>
    have mem : next p.loop ∈ trace p.loop := by
      rw [trace,dite_eq_right nz.ne']
      exact List.mem_cons_of_mem _ (trace_initial _)
    exact {here with loop := (loop_suffix here.loop).2 _ mem}
  | byte nz =>
    have same : p.remaining = p.remaining-1+1 := by omega
    have before := here.bytes
    rw [same] at before
    exact {here with bytes := .next before}

def height (p : Frame) := p.m+p.exponent+p.right+p.loop.r+p.remaining

def Leaf (p : Frame) := p.s%p.m = 0 ∧ p.exponent = 0 ∧ p.right = 0 ∧
  p.loop.r = 0 ∧ p.remaining = 0

theorem divisor_pos (ad : Admitted d v bits len j) (here : Tracked j len p) : 0 < p.m :=
  (ad.box.descendant (IntervalWorkspace.suspended ad.box here.floor).1).pos

theorem decreasing (ad : Admitted d v bits len j) (here : Tracked j len p)
    (step : Down p q) : height q < height p := by
  cases step with
  | floor nz =>
    have less := Nat.mod_lt p.s (divisor_pos ad here)
    simp only [height,descendFloor]
    omega
  | power nz => simp only [height,descendPower]; omega
  | pair nz =>
    have less := Nat.mod_lt p.left nz
    simp only [height,descendPair]
    omega
  | loop nz =>
    have less := Nat.mod_lt p.loop.oldR nz
    simp only [height,next]
    omega
  | byte nz => simp only [height,descendByte]; omega

theorem down_progress (p : Frame) : Leaf p ∨ ∃ q, Down p q := by
  by_cases a : 0 < p.s%p.m
  · exact .inr ⟨_,.floor a⟩
  by_cases b : 0 < p.exponent
  · exact .inr ⟨_,.power b⟩
  by_cases c : 0 < p.right
  · exact .inr ⟨_,.pair c⟩
  by_cases d : 0 < p.loop.r
  · exact .inr ⟨_,.loop d⟩
  by_cases e : 0 < p.remaining
  · exact .inr ⟨_,.byte e⟩
  left
  unfold Leaf
  omega

/-- Finite histories are proof witnesses only. -/
inductive Path {α : Type} (R : α → α → Prop) : α → α → Prop
  | here (a : α) : Path R a a
  | step {a b c : α} (head : R a b) (tail : Path R b c) : Path R a c

theorem path_preserves {α : Type} {R : α → α → Prop} {P : α → Prop}
    (keep : ∀ {a b}, P a → R a b → P b) {a b : α} (path : Path R a b) (first : P a) :
    P b := by
  induction path with
  | here => exact first
  | step head _ ih => exact ih (keep first head)

theorem down_finish {p : Frame} (ad : Admitted d v bits len j) (here : Tracked j len p) :
    ∃ q, Path Down p q ∧ Leaf q := by
  rcases down_progress p with done|⟨q,step⟩
  · exact ⟨p,.here _,done⟩
  obtain ⟨r,tail,last⟩ := down_finish ad (tracked_down here step)
  exact ⟨r,.step step tail,last⟩
termination_by height p
decreasing_by exact decreasing ad here step

#print axioms start_tracked
#print axioms loop_suffix
#print axioms tracked_down
#print axioms divisor_pos
#print axioms decreasing
#print axioms down_progress
#print axioms path_preserves
#print axioms down_finish

end Cryptopals.ReturnFrame
