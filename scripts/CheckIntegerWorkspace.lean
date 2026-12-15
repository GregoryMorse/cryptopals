import CheckIntegerBudget

/-! Lossless storage for the two Euclidean evaluations, a suspended byte
    conversion and its fixed-length result alongside the interval image. -/

set_option autoImplicit false

namespace Cryptopals.IntegerWorkspace

open IntervalStorage IntervalWorkspace IntegerEuclid EuclidCoefficientInvariant
open EuclidInverseTrace IntegerBoundary FixedXor RSAEntry SRP

variable {bits len w k d v a b i j : ℕ}

def signed (x : ℤ) := if x < 0 then 2*x.natAbs+1 else 2*x.natAbs

theorem signed_inj {x y : ℤ} (eq : signed x = signed y) : x = y := by
  unfold signed at eq
  split at eq <;> split at eq <;> omega

theorem signed_fits {x : ℤ} (size : x.natAbs < 2^bits) : signed x < 2^(bits+1) := by
  rw [pow_succ]
  unfold signed
  split <;> omega

/-- An empty sequence has a distinct code from any nonempty zero string. -/
theorem list_limit {xs : List ℕ} (size : IntervalWorkspace.Small w xs)
    (bound : xs.length ≤ k) : digits w xs < 2^(1+k*w) :=
  (digits_bound size).trans_le (Nat.pow_le_pow_right (by decide)
    (Nat.add_le_add_left (Nat.mul_le_mul_right w bound) 1))

theorem byte_buffer (xs : List Byte) (bound : xs.length ≤ len) :
    digits 8 (xs.map BitVec.toNat) < 2^(1+len*8) := by
  refine list_limit ?_ (by simpa only [List.length_map] using bound)
  intro x member
  obtain ⟨byte,_,rfl⟩ := List.mem_map.mp member
  exact byte.toFin.isLt

theorem byte_buffer_inj {xs ys : List Byte}
    (eq : digits 8 (xs.map BitVec.toNat) = digits 8 (ys.map BitVec.toNat)) : xs = ys := by
  have fit (zs : List Byte) : IntervalWorkspace.Small 8 (zs.map BitVec.toNat) := by
    intro x member
    obtain ⟨byte,_,rfl⟩ := List.mem_map.mp member
    exact byte.toFin.isLt
  have same := digits_inj (by decide) (fit xs) (fit ys) eq
  exact List.map_injective_iff.mpr (fun _ _ h => BitVec.eq_of_toNat_eq h) same

/-- At one point in a descent keep the pair of remainders, the current
    division, the gcd, two coefficients and their product temporary. -/
def pairFields (i j : ℕ) : List ℤ :=
  let r := RSA.extendedGcd i j
  [i,j,↑(i/j),↑(i%j),r.1,r.2.1,r.2.2,((i/j : ℕ) : ℤ)*(RSA.extendedGcd j (i%j)).2.2]

/-- At a loop step keep the remainders, signed coefficients, quotient
    and both products before subtraction. -/
def loopFields (s : EuclidCoefficientInvariant.State) : List ℤ :=
  let q := s.oldR / s.r
  [s.oldR,s.r,s.oldS,s.s,q,↑(q*s.r),(q : ℤ)*s.s]

def Fits (bits : ℕ) (xs : List ℤ) := ∀ x ∈ xs, x.natAbs < 2^bits

theorem pair_fits {qs : List ℕ} (room : 0 < bits) (ha : a < 2^bits) (hb : b < 2^bits)
    (path : IntegerEuclid.Pending a b i j qs) : Fits bits (pairFields i j) := by
  obtain ⟨hi,hj,_,_⟩ := pending_bounds ha hb path
  obtain ⟨g,x,y,extra⟩ := signed_fields room ha hb path
  have prod : (((i/j : ℕ) : ℤ)*(RSA.extendedGcd j (i%j)).2.2).natAbs < 2^bits := by
    by_cases zero : j = 0
    · simp [zero]
    · exact (extra (Nat.pos_of_ne_zero zero)).2
  intro z member
  simp only [pairFields,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl
  · exact hi
  · exact hj
  · exact (Nat.div_le_self _ _).trans_lt hi
  · exact (Nat.mod_le _ _).trans_lt hi
  · exact g
  · exact x
  · exact y
  · exact prod

theorem loop_fits {s : EuclidCoefficientInvariant.State} (hb : b < 2^bits)
    (valid : EuclidCoefficientInvariant.Valid b s) : Fits bits (loopFields s) := by
  have product : (((s.oldR/s.r : ℕ) : ℤ)*s.s).natAbs < 2^bits := by
    by_cases zero : s.r = 0
    · simp [zero]
    · exact (coefficient_product_bound b s valid zero).trans_lt hb
  intro z member
  simp only [loopFields,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl|rfl|rfl|rfl|rfl|rfl|rfl
  · exact valid.oldRBound.trans_lt hb
  · exact valid.rBound.trans_lt hb
  · exact valid.oldSBound.trans_lt hb
  · exact valid.sBound.trans_lt hb
  · exact (quotient_bound b s valid).trans_lt hb
  · exact (remainder_product_bound b s valid).trans_lt hb
  · exact product

/-- Both Euclidean methods may be represented at once. The conversion
    stack and the fixed-length output are separate byte buffers. -/
structure Payload where
  inner : IntervalWorkspace.Image
  qs : List ℕ
  fields : List ℤ
  pending : List Byte
  output : List Byte

structure Ready (d v bits len : ℕ) (p : Payload) : Prop where
  inner : IntervalWorkspace.Encodable d v bits p.inner
  qs : IntervalWorkspace.Small bits p.qs
  depth : p.qs.length ≤ 2*bits+1
  fields : Fits bits p.fields
  count : p.fields.length ≤ 15
  stack : p.pending.length ≤ len
  full : p.output.length = len

def amount (d v bits len : ℕ) :=
  IntervalWorkspace.space d v bits + stackBits bits + (1+15*(bits+1)) + (1+len*8) + 8*len

def code (d v bits len : ℕ) (p : Payload) :=
  put (put (put (put (imageCode d v bits p.inner)
    (digits bits p.qs) (stackBits bits))
    (digits (bits+1) (p.fields.map signed)) (1+15*(bits+1)))
    (digits 8 (p.pending.map BitVec.toNat)) (1+len*8))
    (decodeInteger p.output) (8*len)

variable {p r : Payload}

theorem field_digits (h : Ready d v bits len p) :
    IntervalWorkspace.Small (bits+1) (p.fields.map signed) := by
  intro x member
  obtain ⟨z,hz,rfl⟩ := List.mem_map.mp member
  exact signed_fits (h.fields z hz)

theorem fields_bound (h : Ready d v bits len p) :
    digits (bits+1) (p.fields.map signed) < 2^(1+15*(bits+1)) :=
  list_limit (field_digits h) (by rw [List.length_map]; exact h.count)

theorem output_bound (h : Ready d v bits len p) : decodeInteger p.output < 2^(8*len) := by
  rw [← radix,← h.full]
  exact decoded_bound _

theorem code_bound (h : Ready d v bits len p) : code d v bits len p < 2^amount d v bits len :=
  put_fits (put_fits (put_fits (put_fits (image_bound h.inner)
    (list_limit h.qs h.depth)) (fields_bound h)) (byte_buffer _ h.stack)) (output_bound h)

theorem code_inj (room : 0 < bits) (h : Ready d v bits len p) (g : Ready d v bits len r)
    (same : code d v bits len p = code d v bits len r) : p = r := by
  unfold code at same
  obtain ⟨a,output⟩ := put_inj (output_bound h) (output_bound g) same
  obtain ⟨b,bytes⟩ := put_inj (byte_buffer _ h.stack) (byte_buffer _ g.stack) a
  obtain ⟨c,fields⟩ := put_inj (fields_bound h) (fields_bound g) b
  obtain ⟨inner,qs⟩ := put_inj (list_limit h.qs h.depth) (list_limit g.qs g.depth) c
  have inside := image_inj h.inner g.inner inner
  have quots := digits_inj room h.qs g.qs qs
  have eq := digits_inj (Nat.succ_pos bits) (field_digits h) (field_digits g) fields
  have words : p.fields = r.fields := List.map_injective_iff.mpr (fun _ _ => signed_inj) eq
  have stack := byte_buffer_inj bytes
  have full := IntegerBoundary.code_inj (h.full.trans g.full.symm) output
  cases p
  cases r
  simp only at inside quots words stack full
  rw [inside,quots,words,stack,full]

theorem live {core : IntervalWorkspace.Image} {qs : List ℕ} {x y : ℕ} {xs : List Byte}
    {s : EuclidCoefficientInvariant.State}
    (inner : IntervalWorkspace.Encodable d v bits core)
    (room : 0 < bits) (ha : a < 2^bits) (hb : b < 2^bits) (pos : 0 < b)
    (pair : IntegerEuclid.Pending a b i j qs)
    (loop : s ∈ trace (initial a b))
    (fits : x < 256^len) (path : IntegerBoundary.Pending len x k y xs) :
    Ready d v bits len ⟨core,qs,pairFields i j ++ loopFields s,xs,fixedBytes len x⟩ := by
  have small := (pending_bounds ha hb pair).2.2.1
  have depth := (stack_price ha hb pair).1
  have valid := trace_valid b _ (initial_valid a b pos) s loop
  obtain ⟨_,length,_,_⟩ := pending_bytes fits path
  refine ⟨inner,small,depth,?_,le_rfl,show xs.length ≤ len by omega,fixed_bytes_length _ _⟩
  intro z member
  rcases List.mem_append.mp member with left|right
  · exact pair_fits room ha hb pair z left
  · exact loop_fits hb valid z right

theorem space256 : amount 242 263 256 32 = 890161 := by decide +kernel
theorem space768 : amount 754 775 768 96 = 5858097 := by decide +kernel

#print axioms signed_inj
#print axioms signed_fits
#print axioms list_limit
#print axioms byte_buffer
#print axioms byte_buffer_inj
#print axioms pair_fits
#print axioms loop_fits
#print axioms field_digits
#print axioms fields_bound
#print axioms output_bound
#print axioms code_bound
#print axioms code_inj
#print axioms live
#print axioms space256
#print axioms space768

end Cryptopals.IntegerWorkspace
