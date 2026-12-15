import CheckReturnPop

/-!
Expose just the data required by each transition. The mask for a descent
drops all uncomputed answers. The return mask drops the ancestors' input
arguments. Both read from the same layout, including zero-length buffers.
-/

set_option autoImplicit false

namespace Cryptopals.ReturnRead

open ReturnFrame ReturnPop IntervalWorkspace IntegerWorkspace LiveBank
open IntervalStorage EuclidCoefficientInvariant EuclidInverseTrace
open FixedXor RSAEntry SRP

variable {n b d v bits len : ℕ} {j : Job n} {p : Frame} {r : Result}
variable {snap : Snapshot}

def image (j : Job n) (len : ℕ) (snap : Snapshot) (p : Frame) : Payload :=
  ⟨⟨snap,p.adds,p.parity,registers p.i p.m p.s p.t n j.exponent j.input p.base p.exponent⟩,
    p.qs,pairFields p.left p.right ++ loopFields p.loop,p.bytes,fixedBytes len j.word⟩

theorem image_active (ad : Admitted d v bits len j) (here : Tracked j len p) :
    Suspension n b d v bits len snap (image j len snap p) := by
  unfold image
  rw [here.base]
  exact .atPoint (base := j.base) ad.box ad.narrow here.floor ad.exp ad.input here.power
    ad.left ad.right here.pair ad.value ad.pos ad.modulus here.loop ad.word here.bytes

def loopRead (xs : List ℤ) : State :=
  ⟨(xs.getD 8 0).toNat,(xs.getD 9 0).toNat,xs.getD 10 0,xs.getD 11 0⟩

def highPart (len : ℕ) (m : Payload) : List Byte :=
  m.output.take (len-m.pending.length)

def readDown (len : ℕ) (m : Payload) : Frame :=
  let w := m.inner.fields
  let z := m.fields
  ⟨w.getD 0 0,w.getD 1 0,w.getD 2 0,w.getD 3 0,m.inner.additions,w.getD 12 0,
    w.getD 11 0,m.inner.parity,(z.getD 0 0).toNat,(z.getD 1 0).toNat,m.qs,loopRead z,
    len-m.pending.length,decodeInteger (highPart len m),m.pending⟩

def readUp (len : ℕ) (m : Payload) : Result :=
  let w := m.inner.fields
  let z := m.fields
  ⟨m.inner.additions,w.getD 7 0,m.inner.parity,w.getD 13 0,w.getD 11 0,m.qs,
    ((z.getD 4 0).toNat,z.getD 5 0,z.getD 6 0),loopRead z,highPart len m,m.pending⟩

theorem high_part (ad : Admitted d v bits len j) (here : Tracked j len p) :
    highPart len (image j len snap p) = fixedBytes p.remaining p.word := by
  obtain ⟨_,width,eq,_⟩ := IntegerBoundary.pending_bytes ad.word here.bytes
  have length : len-p.bytes.length = (fixedBytes p.remaining p.word).length := by
    rw [fixed_bytes_length]
    omega
  change (fixedBytes len j.word).take (len-p.bytes.length) = _
  rw [← eq,length,List.take_left]

theorem down_read (ad : Admitted d v bits len j) (here : Tracked j len p) :
    readDown len (image j len snap p) = p := by
  obtain ⟨fit,width,_⟩ := IntegerBoundary.pending_bytes ad.word here.bytes
  have left : len-p.bytes.length = p.remaining := by omega
  unfold readDown
  rw [high_part ad here,IntegerBoundary.encode_decode fit]
  change Frame.mk p.i p.m p.s p.t p.adds p.exponent p.base p.parity
    (Int.ofNat p.left).toNat (Int.ofNat p.right).toNat p.qs
    ⟨(Int.ofNat p.loop.oldR).toNat,(Int.ofNat p.loop.r).toNat,p.loop.oldS,p.loop.s⟩
    (len-p.bytes.length) p.word p.bytes = p
  rw [left]
  rfl

theorem up_read (ad : Admitted d v bits len j) (here : Tracked j len p) :
    readUp len (image j len snap p) = meaning n p := by
  unfold readUp
  rw [high_part ad here]
  rfl

/-- Only the width, the active payload and the direction are needed
    to read the next step. No predecessor or future trace is supplied. -/
theorem descent_image (ad : Admitted d v bits len j) (here : Tracked j len p)
    (snap : Snapshot) :
    ∃ data, Suspension n b d v bits len snap data ∧ data.inner.lists = snap ∧
      readDown len data = p :=
  ⟨image j len snap p,image_active ad here,rfl,down_read ad here⟩

theorem return_image (ad : Admitted d v bits len j) (here : Returning j len r)
    (snap : Snapshot) :
    ∃ data, Suspension n b d v bits len snap data ∧ data.inner.lists = snap ∧
      readUp len data = r := by
  obtain ⟨p,tracked,eq⟩ := return_witness here
  exact ⟨image j len snap p,image_active ad tracked,rfl,(up_read ad tracked).trans eq⟩

/-- Both views agree at the switch to return, including a zero byte
    width. The high part is then empty and no low byte is discarded. -/
theorem switch (ad : Admitted d v bits len j) (here : Tracked j len p)
    (leaf : Leaf p) :
    let data := image j len snap p
    beginReturn n (readDown len data) = readUp len data := by
  dsimp only
  rw [down_read ad here,up_read ad here,leaf_values ad here leaf]

theorem exact_bytes (ad : Admitted d v bits len j) (here : Returning j len r) :
    r.high ++ r.low = fixedBytes len j.word ∧
    r.high.length + r.low.length = len ∧ decodeInteger (r.high ++ r.low) = j.word := by
  obtain ⟨k,y,path,eq⟩ := here.bytes
  have full := (IntegerBoundary.pending_bytes ad.word path).2.2.1
  rw [eq] at full
  refine ⟨full,?_,?_⟩
  · rw [← List.length_append,full,fixed_bytes_length]
  · rw [full,IntegerBoundary.encode_decode ad.word]

#print axioms image_active
#print axioms high_part
#print axioms down_read
#print axioms up_read
#print axioms descent_image
#print axioms return_image
#print axioms switch
#print axioms exact_bytes

end Cryptopals.ReturnRead
