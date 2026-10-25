import IntegerJacobianArithmetic

set_option autoImplicit false

/-! The actual repeated mixed-add window stores the current point before
each update and returns the next cursor. It composes across chunk boundaries
and decodes exactly to an arithmetic progression in the curve group. -/
namespace Cryptopals.JacobianWindows

open Cryptopals.AffineCanonicalCoordinates
open Cryptopals.IntegerJacobianArithmetic

def window (p : Nat) (a : Int) (infinityY : Nat) (reduceFourth : Bool) (step : Option (Nat × Nat)) :
    Nat → Point → List Point × Point
  | 0, start => ([], start)
  | count + 1, start =>
      let later := window p a infinityY reduceFourth step count (addFixed p a infinityY reduceFourth start step)
      (start :: later.1, later.2)

def groupWindow {G : Type*} [AddMonoid G] (start step : G) (count : Nat) : List G :=
  (List.range count).map (fun index => start + index • step)

theorem group_window_succ {G : Type*} [AddCommMonoid G] (start step : G) (count : Nat) :
    groupWindow start step (count + 1) = start :: groupWindow (start + step) step count := by
  simp only [groupWindow, List.range_succ_eq_map, List.map_cons, zero_nsmul, add_zero, List.map_map]
  congr 1
  apply List.map_congr_left
  intro index member
  simp only [Function.comp_apply, succ_nsmul]
  abel

theorem window_length (p : Nat) (a : Int) (infinityY : Nat) (reduceFourth : Bool)
    (step : Option (Nat × Nat)) (count : Nat) (start : Point) :
    (window p a infinityY reduceFourth step count start).1.length = count := by
  induction count generalizing start with
  | zero => rfl
  | succ count ih => simp only [window, List.length_cons, ih]

theorem window_append (p : Nat) (a : Int) (infinityY : Nat) (reduceFourth : Bool)
    (step : Option (Nat × Nat)) (first second : Nat) (start : Point) :
    window p a infinityY reduceFourth step (first + second) start =
      let prior := window p a infinityY reduceFourth step first start
      let later := window p a infinityY reduceFourth step second prior.2
      (prior.1 ++ later.1, later.2) := by
  induction first generalizing start with
  | zero => simp only [Nat.zero_add, window, List.nil_append]
  | succ first ih => simp only [Nat.succ_add, window, ih, List.cons_append]

variable (p : Nat) [Fact (Nat.Prime p)]

theorem window_canonical (a : Int) (infinityY : Nat) (reduceFourth : Bool) (step : Option (Nat × Nat))
    (count : Nat) (start : Point) (infinityBound : infinityY < p)
    (stepValid : AffineCanonicalCoordinates.Canonical p step) (startValid : IntegerJacobianArithmetic.Canonical p start) :
    (∀ point ∈ (window p a infinityY reduceFourth step count start).1, IntegerJacobianArithmetic.Canonical p point) ∧
      IntegerJacobianArithmetic.Canonical p (window p a infinityY reduceFourth step count start).2 := by
  induction count generalizing start with
  | zero => exact ⟨by simp [window], startValid⟩
  | succ count ih =>
      have updated := add_canonical p a infinityY reduceFourth start step infinityBound startValid stepValid
      obtain ⟨later, final⟩ := ih _ updated
      change (∀ point ∈ start :: _, IntegerJacobianArithmetic.Canonical p point) ∧ _
      simp only [List.forall_mem_cons]
      exact ⟨⟨startValid, later⟩, final⟩

theorem window_group (a b : Int) (infinityY : Nat) (reduceFourth : Bool) (count : Nat) (start : Point)
    (P Q : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point)
    (twoNonzero : (2 : ZMod p) ≠ 0) (infinityBound : infinityY < p)
    (startValid : IntegerJacobianArithmetic.Canonical p start)
    (represents : JacobianGroupArithmetic.Represents _ _ (JacobianBatchDecode.importPoint p start) P) :
    ((window p a infinityY reduceFourth (pointCoordinates p Q) count start).1.map
        (fun point => SchoofProjective.affine (JacobianBatchDecode.importPoint p point)),
      SchoofProjective.affine (JacobianBatchDecode.importPoint p
        (window p a infinityY reduceFourth (pointCoordinates p Q) count start).2)) =
      ((groupWindow P Q count).map AffinePointArithmetic.encode,
        AffinePointArithmetic.encode (P + count • Q)) := by
  induction count generalizing start P with
  | zero =>
      simp only [window, groupWindow, List.range_zero, List.map_nil, zero_nsmul, add_zero]
      exact congrArg (fun coordinate => ([], coordinate)) represents
  | succ count ih =>
      have updated := add_canonical p a infinityY reduceFourth start (pointCoordinates p Q) infinityBound startValid
        (point_coordinates_canonical p _ _ Q)
      have updatedRep := IntegerJacobianArithmetic.add_group p a b infinityY reduceFourth start P Q twoNonzero startValid represents
      have later := ih _ (P + Q) updated updatedRep
      have listResult := congrArg Prod.fst later
      have finalResult := congrArg Prod.snd later
      dsimp only at listResult finalResult
      apply Prod.ext
      · simp only [window, List.map_cons, group_window_succ, List.map_cons]
        rw [represents, listResult]
      · change SchoofProjective.affine (JacobianBatchDecode.importPoint p
          (window p a infinityY reduceFourth (pointCoordinates p Q) count
            (addFixed p a infinityY reduceFourth start (pointCoordinates p Q))).2) = _
        rw [finalResult]
        congr 1
        simp only [succ_nsmul]
        abel

theorem decode_export (point : Point) (valid : point.z < p) :
    JacobianBatchDecode.decodeWithInverse p point ((point.z : ZMod p)⁻¹).val =
      exportCoordinates p (SchoofProjective.affine (JacobianBatchDecode.importPoint p point)) := by
  rw [← JacobianBatchDecode.decode_field p point valid]
  exact (export_import p _ (JacobianBatchDecode.decode_canonical p point _)).symm

theorem window_affine (a b : Int) (infinityY : Nat) (reduceFourth : Bool) (count : Nat) (start : Point)
    (P Q : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point)
    (twoNonzero : (2 : ZMod p) ≠ 0) (infinityBound : infinityY < p)
    (startValid : IntegerJacobianArithmetic.Canonical p start)
    (represents : JacobianGroupArithmetic.Represents _ _ (JacobianBatchDecode.importPoint p start) P) :
    JacobianBatchDecode.affine p (window p a infinityY reduceFourth (pointCoordinates p Q) count start).1 =
      .ok ((groupWindow P Q count).map (pointCoordinates p)) := by
  let produced := (window p a infinityY reduceFourth (pointCoordinates p Q) count start).1
  have canonical := (window_canonical p a infinityY reduceFourth (pointCoordinates p Q) count start infinityBound
    (point_coordinates_canonical p _ _ Q) startValid).1
  have valid : ∀ point ∈ produced, point.z < p := fun point member => (canonical point member).2.2
  have groupResult := congrArg Prod.fst (window_group p a b infinityY reduceFourth count start P Q twoNonzero
    infinityBound startValid represents)
  have exported := congrArg (fun values => values.map (exportCoordinates p)) groupResult
  simp only [List.map_map] at exported
  rw [JacobianBatchDecode.affine_exact p produced valid]
  have computed : produced.map (fun point => JacobianBatchDecode.decodeWithInverse p point ((point.z : ZMod p)⁻¹).val) =
      produced.map (fun point => exportCoordinates p (SchoofProjective.affine (JacobianBatchDecode.importPoint p point))) := by
    apply List.map_congr_left
    intro point member
    exact decode_export p point (valid point member)
  rw [computed]
  exact congrArg Except.ok exported

theorem twist_value (scale shift : Int) (point : Point) (valid : point.z < p) :
    JacobianBatchDecode.twistWithInverse p scale shift point ((point.z : ZMod p)⁻¹).val =
      (JacobianBatchDecode.twistSpecification p scale shift point).val := by
  have same := congrArg ZMod.val (JacobianBatchDecode.twist_field p scale shift point valid)
  have bounded := JacobianBatchDecode.twist_canonical p scale shift point ((point.z : ZMod p)⁻¹).val
  simpa only [ZMod.val_natCast, Nat.mod_eq_of_lt bounded] using same

theorem window_twist (a b scale shift : Int) (infinityY : Nat) (reduceFourth : Bool) (count : Nat) (start : Point)
    (P Q : (AffinePointArithmetic.curve (a : ZMod p) (b : ZMod p)).Point)
    (twoNonzero : (2 : ZMod p) ≠ 0) (infinityBound : infinityY < p)
    (startValid : IntegerJacobianArithmetic.Canonical p start)
    (represents : JacobianGroupArithmetic.Represents _ _ (JacobianBatchDecode.importPoint p start) P) :
    JacobianBatchDecode.twist p scale shift (window p a infinityY reduceFourth (pointCoordinates p Q) count start).1 =
      .ok ((groupWindow P Q count).map (fun point => (((AffinePointArithmetic.encode point).map
        (fun pair => pair.1 * (scale : ZMod p) - (shift : ZMod p))).getD 0).val)) := by
  let produced := (window p a infinityY reduceFourth (pointCoordinates p Q) count start).1
  have canonical := (window_canonical p a infinityY reduceFourth (pointCoordinates p Q) count start infinityBound
    (point_coordinates_canonical p _ _ Q) startValid).1
  have valid : ∀ point ∈ produced, point.z < p := fun point member => (canonical point member).2.2
  have groupResult := congrArg Prod.fst (window_group p a b infinityY reduceFourth count start P Q twoNonzero
    infinityBound startValid represents)
  have exported := congrArg (fun values => values.map (fun coordinate =>
    ((coordinate.map (fun pair => pair.1 * (scale : ZMod p) - (shift : ZMod p))).getD 0).val)) groupResult
  simp only [List.map_map] at exported
  rw [JacobianBatchDecode.twist_exact p scale shift produced valid]
  have computed : produced.map (fun point => JacobianBatchDecode.twistWithInverse p scale shift point ((point.z : ZMod p)⁻¹).val) =
      produced.map (fun point => (JacobianBatchDecode.twistSpecification p scale shift point).val) := by
    apply List.map_congr_left
    intro point member
    exact twist_value p scale shift point (valid point member)
  rw [computed]
  exact congrArg Except.ok exported

end Cryptopals.JacobianWindows
