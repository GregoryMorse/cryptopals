import CheckIntegerEuclid
import PaddingFactorRecovery48

/-!
Cost of crossing the integer and byte boundaries. Only fixed-width
values are admitted. Width zero, leading zero bytes and products of
two unreduced maximum-size operands are covered by the estimates.
-/

set_option autoImplicit false

namespace Cryptopals.IntegerBoundary

open RSAEntry FixedXor SRP IntegerEuclid IntervalPrimitives
open PaddingFactorRecovery48 ModularArithmetic EuclideanWorkBound

variable {n e x a b m g bits w len : ℕ}

theorem radix (len : ℕ) : 256^len = 2^(8*len) := by
  rw [pow_mul]
  rfl

theorem decoded_bound (xs : List Byte) : decodeInteger xs < 256^xs.length := by
  induction xs using List.reverseRecOn with
  | nil => simp [decodeInteger]
  | append_singleton data byte ih =>
    rw [decodeInteger_append_digit,List.length_append,List.length_singleton,pow_succ]
    have width : byte.toNat < 256 := byte.toFin.isLt
    omega

/-- Both directions use exactly len bytes, so leading zeros are retained. -/
theorem encode_decode (fits : x < 256^len) :
    decodeInteger (fixedBytes len x) = x := by
  induction len generalizing x with
  | zero =>
    simp only [pow_zero] at fits
    simp [fixedBytes,decodeInteger,show x = 0 by omega]
  | succ len ih =>
    rw [pow_succ] at fits
    rw [fixedBytes,decodeInteger_append_digit,ih ((Nat.div_lt_iff_lt_mul (by decide)).mpr fits)]
    simp only [BitVec.toNat_ofNat]
    change 256 * (x / 256) + x % 256 = x
    exact Nat.div_add_mod _ _

/-- A fixed-length list needs no additional delimiter. -/
theorem code_inj {xs ys : List Byte} (lenEq : xs.length = ys.length)
    (same : decodeInteger xs = decodeInteger ys) : xs = ys := by
  have eq := fixed_bytes_decode xs
  rw [same,lenEq,fixed_bytes_decode] at eq
  exact eq.symm

/-- The append in fixedBytes traverses the previous list each time.
    Include that traversal, then the multiply and add of the decoder.
    A linear slot is allowed for each cell traversed or returned. -/
def bytePrice (w : ℕ) : ℕ → ℕ
  | 0 => 2*w
  | k+1 => bytePrice w k + fee w 6 1 2 + k*w

theorem byte_price_exact (w len : ℕ) :
    2 * bytePrice w len = 4*w + 2*len*fee w 6 1 2 + len*(len-1)*w := by
  induction len with
  | zero => simp [bytePrice]; ring
  | succ len ih =>
    rw [bytePrice,Nat.mul_add,Nat.mul_add,ih,Nat.add_sub_cancel]
    cases len with
    | zero => simp
    | succ k => rw [Nat.add_sub_cancel]; ring

/-- Suspended conversion discards exactly one low byte per division.
    Each byte suffices to restore its parent argument. -/
inductive Pending (len x : ℕ) : ℕ → ℕ → List Byte → Prop
  | start : Pending len x len x []
  | next {k y : ℕ} {xs : List Byte} (prev : Pending len x (k+1) y xs) :
      Pending len x k (y/256) (BitVec.ofNat 8 y :: xs)

theorem pending_bytes {k y : ℕ} {xs : List Byte} (fits : x < 256^len)
    (path : Pending len x k y xs) :
    y < 256^k ∧ k+xs.length = len ∧
    fixedBytes k y ++ xs = fixedBytes len x ∧
    decodeInteger xs < 2^(8*len) := by
  have core : y < 256^k ∧ k+xs.length = len ∧
      fixedBytes k y ++ xs = fixedBytes len x := by
    induction path with
    | start => simp [fits]
    | @next k y xs prev ih =>
      obtain ⟨bound,length,eq⟩ := ih
      rw [pow_succ] at bound
      rw [fixedBytes,List.append_assoc,List.singleton_append] at eq
      exact ⟨(Nat.div_lt_iff_lt_mul (by decide)).mpr bound,by rw [List.length_cons]; omega,eq⟩
  refine ⟨core.1,core.2.1,core.2.2,?_⟩
  rw [← radix]
  have count := core.2.1
  exact (decoded_bound xs).trans_le (Nat.pow_le_pow_right (by decide) (by omega))

/-- Charge either recurrence for the signed coefficient. -/
inductive Method where
  | pair
  | loop

def inverseWork (method : Method) (w a m : ℕ) :=
  match method with
  | .pair => IntegerEuclid.price w a m
  | .loop => EuclidInverseWork.wrapperCost a m

def inverseCap (w bits : ℕ) :=
  max (IntegerEuclid.ceiling w bits) (EuclidInverseWork.inverseBudget bits)

theorem inverse_le (method : Method) (w : ℕ) (pos : 0 < m)
    (arg : a < 2^bits) (modulus : m < 2^bits) :
    inverseWork method w a m ≤ inverseCap w bits ∧ (RSA.inverse a m).toNat < m := by
  obtain ⟨_,small,iter,recCost,_⟩ := inverse_agreement pos arg modulus w
  refine ⟨?_,small⟩
  cases method
  · exact recCost.trans (le_max_left _ _)
  · exact iter.trans (le_max_right _ _)

/-- Arithmetic of one power followed by a product and a remainder.
    A full extra reduction is reserved for its base. -/
def scaledPower (w e : ℕ) := powerCost w e + fee w 3 1 2
def scaledCap (w bits : ℕ) := powerCeiling w bits + fee w 3 1 2

theorem scaled_le (pos : 0 < n) (wide : n*n < 2^w) (exp : e < 2^bits)
    (canonical : x < n) (a : ℕ) :
    scaledPower w e ≤ scaledCap w bits ∧
    x * powMod (a%n) e n < 2^w ∧
    x * powMod (a%n) e n % n < n ∧
    ∃ depth, PowerTrace w (a%n) n e depth (powerCost w e) ∧ depth ≤ bits+1 := by
  obtain ⟨trace,price⟩ := power_trace pos wide exp ⟨a%n,Nat.mod_lt _ pos⟩
  have bound := powMod_bound (a%n) e n pos
  exact ⟨Nat.add_le_add price le_rfl,(Nat.mul_le_mul canonical.le bound.le).trans_lt wide,
    Nat.mod_lt _ pos,trace⟩

/-- The arithmetic on a proper divisor is bounded by the original width,
    independently of how the divisor was obtained. -/
theorem period_bounds (factor : g ∣ n) (proper : g < n) (large : 1 < g) :
    0 < periodFromFactor n g ∧ periodFromFactor n g ≤ n := by
  have eq := Nat.mul_div_cancel' factor
  have bigger : 1 < n/g := by
    by_contra! h
    have le := Nat.mul_le_mul_left g h
    rw [eq,Nat.mul_one] at le
    omega
  unfold periodFromFactor
  exact ⟨Nat.mul_pos (by omega) (by omega),
    (Nat.mul_le_mul (Nat.sub_le _ _) (Nat.sub_le _ _)).trans eq.le⟩

/-- After an ordinary final correction only a normalized product, a
    check power and byte conversion are needed. A missing result and
    a value outside the canonical interval stop before this charge. -/
def finish (method : Method) (w n e a len : ℕ) (result : Option ℤ) :=
  match result with
  | none => w
  | some z =>
    if 0 ≤ z ∧ z < (n : ℤ) then
      fee w 6 1 1 + inverseWork method w a n + powerCost w e + bytePrice w len
    else 3*w

def finishCap (w bits len : ℕ) :=
  fee w 6 1 1 + inverseCap w bits + powerCeiling w bits + bytePrice w len

theorem finish_le (method : Method) (positive : 0 < n) (size : n < 2^bits)
    (wide : n*n < 2^w) (exp : e < 2^bits) (arg : a < 2^bits)
    (len : ℕ) (result : Option ℤ) :
    finish method w n e a len result ≤ finishCap w bits len := by
  have inv := (inverse_le method w positive arg size).1
  have power := (power_trace positive wide exp ⟨0,positive⟩).2
  have room : 3*w ≤ finishCap w bits len := by unfold finishCap fee; omega
  cases result with
  | none => exact (show w ≤ 3*w by omega).trans room
  | some z =>
    rw [finish]
    split
    · exact Nat.add_le_add (Nat.add_le_add (Nat.add_le_add le_rfl inv) power) le_rfl
    · exact room

theorem corrected_output (positive : 0 < n) (capacity : n < 256^len)
    (wide : n*n < 2^w) (canonical : x < n) (a : ℕ) :
    let product := x * (RSA.inverse a n).toNat
    product < 2^w ∧ product % n < n ∧
    decodeInteger (fixedBytes len (product % n)) = product % n := by
  have inv := RSA.inverse_bounds a n positive
  have bound : (RSA.inverse a n).toNat ≤ n := by omega
  exact ⟨(Nat.mul_le_mul canonical.le bound).trans_lt wide,Nat.mod_lt _ positive,
    encode_decode ((Nat.mod_lt _ positive).trans capacity)⟩

/-- The initial gcd is accounted for separately. This branch uses
    the existing period, inverse and modular power expressions. -/
def alternate (method : Method) (w n e x len : ℕ) :=
  let m := periodFromFactor n (factorFromResidue x n)
  fee w 8 1 1 + inverseWork method w e m +
    powerCost w (RSA.inverse e m).toNat + powerCost w e + bytePrice w len

def alternateCap (w bits len : ℕ) :=
  fee w 8 1 1 + inverseCap w bits +
    powerCeiling w bits + powerCeiling w bits + bytePrice w len

theorem alternate_le (method : Method) (positive : 0 < x) (canonical : x < n)
    (nonunit : 1 < factorFromResidue x n) (size : n < 2^bits)
    (wide : n*n < 2^w) (exp : e < 2^bits) (capacity : n < 256^len) :
    alternate method w n e x len ≤ alternateCap w bits len ∧
    recoverFromFactor x e n < n ∧
    decodeInteger (fixedBytes len (recoverFromFactor x e n)) = recoverFromFactor x e n := by
  have pos := positive.trans canonical
  have proper : factorFromResidue x n < n :=
    (Nat.le_of_dvd positive (Nat.gcd_dvd_left x n)).trans_lt canonical
  obtain ⟨mp,ml⟩ := period_bounds (Nat.gcd_dvd_right x n) proper nonunit
  obtain ⟨inv,small⟩ := inverse_le method w mp exp (ml.trans_lt size)
  have first := (power_trace pos wide (small.trans (ml.trans_lt size)) ⟨x,canonical⟩).2
  have second := (power_trace pos wide exp ⟨x,canonical⟩).2
  have inside : recoverFromFactor x e n < n := powMod_bound _ _ _ pos
  exact ⟨Nat.add_le_add (Nat.add_le_add (Nat.add_le_add (Nat.add_le_add le_rfl inv) first)
    second) le_rfl,inside,encode_decode (inside.trans capacity)⟩

#print axioms radix
#print axioms decoded_bound
#print axioms encode_decode
#print axioms code_inj
#print axioms byte_price_exact
#print axioms pending_bytes
#print axioms inverse_le
#print axioms scaled_le
#print axioms period_bounds
#print axioms finish_le
#print axioms corrected_output
#print axioms alternate_le

end Cryptopals.IntegerBoundary
