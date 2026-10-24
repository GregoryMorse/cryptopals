import BinaryProvenanceReplay

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Finite-array mathematical core of the homogeneous certificate checker.
All numerical bounds, distinctness, provenance, both minors and original
equations are checked by executable finite loops. Array shapes and coordinate
ranges are explicit in the typed data and their exported-list guard theorem. -/
namespace Cryptopals.BinaryKernelCertificate

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCM64RowProvenanceCertificate
open Cryptopals.BinaryProvenanceReplay

structure Data (rows width rank nullity : Nat) where
  pivots : Fin rank → Fin width
  pivotRows : Fin rank → Nat
  provenance : Fin rank → Nat
  free : Fin nullity → Fin width
  vectors : Fin nullity → Nat

def every (count : Nat) (predicate : Fin count → Bool) : Bool :=
  (List.finRange count).all predicate

theorem every_iff (count : Nat) (predicate : Fin count → Bool) :
    every count predicate = true ↔ ∀ index, predicate index = true := by
  simp [every, List.all_eq_true]

def Checks {rows width rank nullity : Nat} (source : Fin rows → Nat)
    (data : Data rows width rank nullity) : Prop :=
  rank + nullity = width ∧
  (∀ row, source row < 2 ^ width) ∧
  (∀ index, data.pivotRows index < 2 ^ width ∧ data.provenance index < 2 ^ rows ∧
    recompute source (data.provenance index) = data.pivotRows index ∧
    ∀ other, (data.pivotRows index).testBit (data.pivots other).val = decide (index = other)) ∧
  (List.ofFn (fun index => (data.pivots index).val)).Nodup ∧
  (List.ofFn (fun index => (data.free index).val)).Nodup ∧
  (∀ index, data.vectors index < 2 ^ width ∧
    ∀ other, (data.vectors index).testBit (data.free other).val = decide (index = other)) ∧
  ∀ index row, Cryptopals.GCMLengthExtension.manualPackedDot width (source row) (data.vectors index) = 0

def check {rows width rank nullity : Nat} (source : Fin rows → Nat)
    (data : Data rows width rank nullity) : Bool :=
  decide (rank + nullity = width) &&
  every rows (fun row => decide (source row < 2 ^ width)) &&
  every rank (fun index => decide (data.pivotRows index < 2 ^ width) &&
    decide (data.provenance index < 2 ^ rows) &&
    decide (recompute source (data.provenance index) = data.pivotRows index) &&
    every rank (fun other => decide
      ((data.pivotRows index).testBit (data.pivots other).val = decide (index = other)))) &&
  decide (List.ofFn (fun index => (data.pivots index).val)).Nodup &&
  decide (List.ofFn (fun index => (data.free index).val)).Nodup &&
  every nullity (fun index => decide (data.vectors index < 2 ^ width) &&
    every nullity (fun other => decide
      ((data.vectors index).testBit (data.free other).val = decide (index = other)))) &&
  every nullity (fun index => every rows (fun row => decide
    (Cryptopals.GCMLengthExtension.manualPackedDot width (source row) (data.vectors index) = 0)))

theorem check_iff {rows width rank nullity : Nat} (source : Fin rows → Nat)
    (data : Data rows width rank nullity) : check source data = true ↔ Checks source data := by
  simp only [check, Checks, Bool.and_eq_true, decide_eq_true_eq, every_iff, and_assoc]

theorem onehot_independent {count width : Nat} (vectors : Fin count → Fin width → ZMod 2)
    (coordinate : Fin count → Fin width)
    (minor : ∀ index other, vectors index (coordinate other) = if index = other then 1 else 0) :
    LinearIndependent (ZMod 2) vectors := by
  rw [linearIndependent_iff']
  intro selected coefficients vanishes index included
  have atCoordinate := congrFun vanishes (coordinate index)
  simp only [Finset.sum_apply, Pi.smul_apply, Pi.zero_apply, minor, smul_eq_mul] at atCoordinate
  simpa [included] using atCoordinate

theorem checked_independent {rows width rank nullity : Nat} (source : Fin rows → Nat)
    (data : Data rows width rank nullity) (accepted : check source data = true) :
    LinearIndependent (ZMod 2) (fun index => unpackBits width (data.vectors index)) := by
  have valid := (check_iff source data).mp accepted
  apply onehot_independent _ data.free
  intro index other
  simp only [unpackBits, (valid.2.2.2.2.2.1 index).2 other, decide_eq_true_eq]

theorem checked_kernel {rows width rank nullity : Nat} (source : Fin rows → Nat)
    (data : Data rows width rank nullity) (accepted : check source data = true) (index : Fin nullity) :
    unpackBits width (data.vectors index) ∈
      LinearMap.ker (rowMap (fun row => unpackBits width (source row))) := by
  have valid := (check_iff source data).mp accepted
  apply (rowMap_zero_iff _ _).mpr
  intro row
  exact (Cryptopals.PackedMatrixSemantics.manual_dot_zero_iff width _ _).mp
    (valid.2.2.2.2.2.2 index row)

theorem check_sound {rows width rank nullity : Nat} (source : Fin rows → Nat)
    (data : Data rows width rank nullity) (accepted : check source data = true) :
    Submodule.span (ZMod 2) (Set.range (fun index => unpackBits width (data.vectors index))) =
      LinearMap.ker (rowMap (fun row => unpackBits width (source row))) := by
  have valid := (check_iff source data).mp accepted
  refine provenance_and_onehot_kernel_basis (fun row => unpackBits width (source row))
    (fun index => unpackBits rows (data.provenance index)) data.pivots ?_
    (fun index => unpackBits width (data.vectors index)) (checked_kernel source data accepted)
    (checked_independent source data accepted) valid.1
  intro index other
  have represented := congrFun (unpack_recompute width source (data.provenance index)) (data.pivots other)
  rw [(valid.2.2.1 index).2.2.1] at represented
  change _ = Cryptopals.GCM64RowProvenanceCertificate.combinedRows
    (fun row => unpackBits width (source row))
    (fun index => unpackBits rows (data.provenance index)) index (data.pivots other) at represented
  rw [← represented]
  simp only [unpackBits, (valid.2.2.1 index).2.2.2 other, decide_eq_true_eq]

theorem checked_rank_exact {rows width rank nullity : Nat} (source : Fin rows → Nat)
    (data : Data rows width rank nullity) (accepted : check source data = true) :
    Module.finrank (ZMod 2) (LinearMap.range (rowMap (fun row => unpackBits width (source row)))) = rank := by
  have kernelDimension : Module.finrank (ZMod 2)
      (Submodule.span (ZMod 2) (Set.range (fun index => unpackBits width (data.vectors index)))) = nullity := by
    simpa only [Fintype.card_fin] using finrank_span_eq_card (checked_independent source data accepted)
  rw [check_sound source data accepted] at kernelDimension
  have dimensions := (rowMap (fun row => unpackBits width (source row))).finrank_range_add_finrank_ker
  rw [kernelDimension, Module.finrank_fin_fun] at dimensions
  have count := ((check_iff source data).mp accepted).1
  omega

theorem rejects_wrong_count {rows width rank nullity : Nat} (source : Fin rows → Nat)
    (data : Data rows width rank nullity) (wrong : rank + nullity ≠ width) : check source data = false := by
  apply Bool.eq_false_iff.mpr
  intro accepted
  exact wrong ((check_iff source data).mp accepted).1

theorem rejects_wrong_provenance {rows width rank nullity : Nat} (source : Fin rows → Nat)
    (data : Data rows width rank nullity) (index : Fin rank)
    (wrong : recompute source (data.provenance index) ≠ data.pivotRows index) : check source data = false := by
  apply Bool.eq_false_iff.mpr
  intro accepted
  exact wrong (((check_iff source data).mp accepted).2.2.1 index).2.2.1

def shapeCheck {rows width rank nullity : Nat} (data : Data rows width rank nullity) : Bool :=
  decide ((List.ofFn data.pivots).length = rank) &&
  decide ((List.ofFn data.pivotRows).length = rank) &&
  decide ((List.ofFn data.provenance).length = rank) &&
  decide ((List.ofFn data.free).length = nullity) &&
  decide ((List.ofFn data.vectors).length = nullity) &&
  every rank (fun index => decide ((data.pivots index).val < width)) &&
  every nullity (fun index => decide ((data.free index).val < width))

theorem exported_shape_valid {rows width rank nullity : Nat} (data : Data rows width rank nullity) :
    shapeCheck data = true := by
  simp only [shapeCheck, Bool.and_eq_true, decide_eq_true_eq, List.length_ofFn, every_iff,
    true_and]
  exact ⟨fun index => (data.pivots index).isLt, fun index => (data.free index).isLt⟩

end Cryptopals.BinaryKernelCertificate
