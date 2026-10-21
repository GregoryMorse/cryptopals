import GCM64PackedGrayWindow
import GCM64RrefNullspace

/-! Interpret the hosts' 2,176-bit unsigned integer rows and vectors in the
linear-algebra certificate model. The manual packed dot is the executable
shift-and-mask proof route; the native popcount remains an optimization. -/
namespace Cryptopals.GCM64PackedBasisCertificate

open Cryptopals.GCMLengthExtension
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCM64PackedGrayWindow

set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

def unpack (value : Nat) : Fin 2176 → ZMod 2 :=
  fun bit => if value.testBit bit.val then 1 else 0

def unpackRows {count : Nat} (rows : Fin count → Nat) :
    Fin count → Fin 2176 → ZMod 2 :=
  fun row => unpack (rows row)

/-- The exact fixed-width integer dot used by the host certificate checker
denotes the abstract GF(2) inner product in its Lean basis theorem. -/
theorem manualPackedDot_eq_linear_dot (row vector : Nat)
    (bounded : vector < 2 ^ 2176) :
    ((manualPackedDot 2176 row vector : Nat) : ZMod 2) =
      dot (unpack row) (unpack vector) := by
  have encoded : (BitVec.ofNat 2176 vector).toNat = vector := by
    change vector % 2 ^ 2176 = vector
    exact Nat.mod_eq_of_lt bounded
  conv_lhs => rw [← encoded]
  rw [manualPackedDot_eq_dotZ]
  unfold dotZ dot unpack
  apply Finset.sum_congr rfl
  intro bit _
  simp only [BitVec.getLsbD_ofNat]
  cases row.testBit bit.val <;>
    cases vector.testBit bit.val <;> simp [bit.isLt]

/-- A packed vector satisfies every source integer equation exactly when its
unpacked vector belongs to the modeled matrix kernel. -/
theorem unpacked_kernel_iff {count : Nat}
    (rows : Fin count → Nat) (vector : Nat)
    (bounded : vector < 2 ^ 2176) :
    rowMap (unpackRows rows) (unpack vector) = 0 ↔
      ∀ row : Fin count, manualPackedDot 2176 (rows row) vector = 0 := by
  rw [rowMap_zero_iff]
  constructor
  · intro zero row
    have atRow := zero row
    change dot (unpack (rows row)) (unpack vector) = 0 at atRow
    rw [← manualPackedDot_eq_linear_dot _ _ bounded] at atRow
    have small : manualPackedDot 2176 (rows row) vector < 2 :=
      Nat.mod_lt _ (by decide)
    have either : manualPackedDot 2176 (rows row) vector = 0 ∨
        manualPackedDot 2176 (rows row) vector = 1 := by omega
    rcases either with zeroValue | oneValue
    · exact zeroValue
    · simp [oneValue] at atRow
  · intro zero row
    change dot (unpack (rows row)) (unpack vector) = 0
    rw [← manualPackedDot_eq_linear_dot _ _ bounded, zero row]
    rfl

/-- The solver's free-column bits give a directly checkable identity minor;
no second Gaussian elimination is needed to certify independence. -/
theorem packed_onehot_minor_independent {freeCount : Nat}
    (vectors : Fin freeCount → Nat)
    (freeColumns : Fin freeCount → Fin 2176)
    (identity : ∀ i j : Fin freeCount,
      (vectors i).testBit (freeColumns j).val = decide (i = j)) :
    LinearIndependent (ZMod 2) (fun index => unpack (vectors index)) := by
  classical
  rw [linearIndependent_iff']
  intro selected coefficients vanishes index included
  have evaluated := congrFun vanishes (freeColumns index)
  simp only [Finset.sum_apply, Pi.smul_apply, smul_eq_mul,
    Pi.zero_apply] at evaluated
  have coordinate (choice : Fin freeCount) :
      unpack (vectors choice) (freeColumns index) =
        if choice = index then 1 else 0 := by
    simp [unpack, identity]
  simp_rw [coordinate] at evaluated
  simpa [included] using evaluated

/-- The actual packed rows and bounded integer vectors used by the hosts
form a complete nullspace certificate when their public rank checks hold. -/
theorem packed_certificate_spans_kernel {count freeCount : Nat}
    (rows : Fin count → Nat) (vectors : Fin freeCount → Nat)
    (bounded : ∀ index, vectors index < 2 ^ 2176)
    (annihilates : ∀ index row,
      manualPackedDot 2176 (rows row) (vectors index) = 0)
    (independent : LinearIndependent (ZMod 2)
      (fun index => unpack (vectors index)))
    (dimension : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (unpackRows rows))) + freeCount = 2176) :
    Submodule.span (ZMod 2)
      (Set.range (fun index => unpack (vectors index))) =
        LinearMap.ker (rowMap (unpackRows rows)) := by
  apply certified_vectors_span_kernel (unpackRows rows)
    (fun index => unpack (vectors index))
  · intro index
    exact (unpacked_kernel_iff rows (vectors index) (bounded index)).mpr
      (annihilates index)
  · exact independent
  · exact dimension

/-- Source-shaped certificate: the packed row checks, a onehot free-column
minor, and independently measured row rank suffice for the complete kernel. -/
theorem packed_onehot_certificate_spans_kernel {count freeCount : Nat}
    (rows : Fin count → Nat) (vectors : Fin freeCount → Nat)
    (freeColumns : Fin freeCount → Fin 2176)
    (bounded : ∀ index, vectors index < 2 ^ 2176)
    (annihilates : ∀ index row,
      manualPackedDot 2176 (rows row) (vectors index) = 0)
    (identity : ∀ i j : Fin freeCount,
      (vectors i).testBit (freeColumns j).val = decide (i = j))
    (dimension : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (unpackRows rows))) + freeCount = 2176) :
    Submodule.span (ZMod 2)
      (Set.range (fun index => unpack (vectors index))) =
        LinearMap.ker (rowMap (unpackRows rows)) := by
  exact packed_certificate_spans_kernel rows vectors bounded annihilates
    (packed_onehot_minor_independent vectors freeColumns identity) dimension

end Cryptopals.GCM64PackedBasisCertificate
