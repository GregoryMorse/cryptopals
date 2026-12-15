import CheckReturnRead

/-! The physical fields of the mathematical register layout used in each
    direction. A descent stores no evaluated subresult and no final byte
    string. A return stores no arguments of a parent operation. -/

set_option autoImplicit false

namespace Cryptopals.ReturnWire

open ReturnFrame ReturnPop ReturnRead LiveBank IntervalWorkspace IntegerWorkspace
open EuclidCoefficientInvariant IntervalStorage FixedXor IntervalBudget

variable {n b d v bits len : ℕ} {j : Job n} {p : Frame} {r : Result}
variable {snap : Snapshot}

def loopData (s : State) : List ℤ := [s.oldR,s.r,s.oldS,s.s]

def loopAt (xs : List ℤ) (i : ℕ) : State :=
  ⟨(xs.getD i 0).toNat,(xs.getD (i+1) 0).toNat,xs.getD (i+2) 0,xs.getD (i+3) 0⟩

def downData (len : ℕ) (snap : Snapshot) (p : Frame) : Payload :=
  ⟨⟨snap,p.adds,p.parity,[p.i,p.m,p.s,p.t,p.exponent,p.base,p.remaining,p.word]⟩,
    p.qs,(p.left:ℤ) :: (p.right:ℤ) :: loopData p.loop,p.bytes,List.replicate len 0⟩

def downView (m : Payload) : Frame :=
  let w := m.inner.fields
  let z := m.fields
  ⟨w.getD 0 0,w.getD 1 0,w.getD 2 0,w.getD 3 0,m.inner.additions,w.getD 4 0,
    w.getD 5 0,m.inner.parity,(z.getD 0 0).toNat,(z.getD 1 0).toNat,m.qs,loopAt z 2,
    w.getD 6 0,w.getD 7 0,m.pending⟩

def upData (snap : Snapshot) (r : Result) : Payload :=
  ⟨⟨snap,r.adds,r.parity,[r.total,r.power,r.base]⟩,
    r.qs,(r.pair.1:ℤ) :: r.pair.2.1 :: r.pair.2.2 :: loopData r.loop,r.low,r.high ++ r.low⟩

def upView (m : Payload) : Result :=
  let w := m.inner.fields
  let z := m.fields
  ⟨m.inner.additions,w.getD 0 0,m.inner.parity,w.getD 1 0,w.getD 2 0,m.qs,
    ((z.getD 0 0).toNat,z.getD 1 0,z.getD 2 0),loopAt z 3,
    m.output.take (m.output.length-m.pending.length),m.pending⟩

theorem down_view (len : ℕ) (snap : Snapshot) (p : Frame) :
    downView (downData len snap p) = p := rfl

theorem up_view (snap : Snapshot) (r : Result) : upView (upData snap r) = r := by
  have split : (r.high ++ r.low).take ((r.high ++ r.low).length-r.low.length) = r.high := by
    rw [List.length_append,Nat.add_sub_cancel,List.take_left]
  change Result.mk r.adds r.total r.parity r.power r.base r.qs r.pair r.loop
    ((r.high ++ r.low).take ((r.high ++ r.low).length-r.low.length)) r.low = r
  rw [split]

/-- Word and byte-count slots use the existing unsigned field budget.
    They can hold the input before a single byte has been converted. -/
theorem byte_word (h : Size n b d v bits len)
    (ad : Admitted d v bits len j) (here : Tracked j len p) :
    p.remaining < 2^reg v ∧ p.word < 2^reg v := by
  obtain ⟨fit,length,_⟩ := IntegerBoundary.pending_bytes ad.word here.bytes
  have room := Nat.pow_le_pow_right (by decide : 0 < 2) h.contain
  have width := h.bytes
  have bound : p.remaining ≤ len := by omega
  have span := Nat.pow_le_pow_right (by decide : 0 < 256) bound
  rw [IntegerBoundary.radix len,← width] at span
  have high := Nat.lt_two_pow_self (n := bits)
  exact ⟨by omega,fit.trans_le (span.trans room)⟩

theorem down_ready (h : Size n b d v bits len) (ad : Admitted d v bits len j)
    (lists : IntervalStorage.Valid d snap) (here : Tracked j len p) :
    Ready d v bits len (downData len snap p) := by
  have full := LiveBank.suspended h lists (image_active ad here)
  have old := full.inner
  refine ⟨⟨lists,old.floor,old.power,?_,old.depth,old.halves,by simp [downData]⟩,
    full.qs,full.depth,?_,by simp [downData,loopData],full.stack,List.length_replicate⟩
  · intro x member
    change x ∈ [p.i,p.m,p.s,p.t,p.exponent,p.base,p.remaining,p.word] at member
    simp only [List.mem_cons,List.not_mem_nil,or_false] at member
    rcases member with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl
    all_goals first
      | exact (byte_word h ad here).1
      | exact (byte_word h ad here).2
      | apply old.words; simp [image,registers]
  · intro x member
    apply full.fields
    simp only [downData,loopData,List.mem_cons,List.not_mem_nil,or_false] at member
    rcases member with rfl|rfl|rfl|rfl|rfl|rfl <;> simp [image,pairFields,loopFields]

theorem up_ready (h : Size n b d v bits len) (ad : Admitted d v bits len j)
    (lists : IntervalStorage.Valid d snap) (here : Returning j len r) :
    Ready d v bits len (upData snap r) := by
  obtain ⟨p,tracked,rfl⟩ := return_witness here
  have full := LiveBank.suspended h lists (image_active ad tracked)
  have old := full.inner
  have bytes := (IntegerBoundary.pending_bytes ad.word tracked.bytes).2.2.1
  refine ⟨⟨lists,old.floor,old.power,?_,old.depth,old.halves,by simp [upData]⟩,
    full.qs,full.depth,?_,by simp [upData,loopData],full.stack,?_⟩
  · intro x member
    apply old.words
    simp only [upData,meaning,List.mem_cons,List.not_mem_nil,or_false] at member
    rcases member with rfl|rfl|rfl <;> simp [image,registers]
  · intro x member
    apply full.fields
    simp only [upData,meaning,loopData,List.mem_cons,List.not_mem_nil,or_false] at member
    rcases member with rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> simp [image,pairFields,loopFields]
  · change (RSAEntry.fixedBytes p.remaining p.word ++ p.bytes).length = len
    rw [bytes,RSAEntry.fixed_bytes_length]

/-- No final word is present in the descent output buffer. -/
theorem blank_output (snap : Snapshot) (len : ℕ) (p : Frame) :
    (downData len snap p).output = List.replicate len 0 := rfl

theorem written_output (ad : Admitted d v bits len j) (here : Returning j len r)
    (snap : Snapshot) : (upData snap r).output = RSAEntry.fixedBytes len j.word :=
  (exact_bytes ad here).1

#print axioms down_view
#print axioms up_view
#print axioms byte_word
#print axioms down_ready
#print axioms up_ready
#print axioms blank_output
#print axioms written_output

end Cryptopals.ReturnWire
