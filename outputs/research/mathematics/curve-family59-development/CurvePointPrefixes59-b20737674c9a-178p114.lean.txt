import CurveFamilyAdmission59

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 100000
set_option maxHeartbeats 0

namespace Cryptopals.CurvePointPrefixes59
open CurveCounterFamily59 CurveFamilyAdmission59 CurveFamilyPlan59 CurveFamilyReadout59

def point210 : Point 210 :=
  .some 0 14628823844745378177968216093057036768 ((ConcreteCurve.curve 210).equation_iff_nonsingular.mp
    (((ConcreteCurve.curve 210).equation_iff 0 14628823844745378177968216093057036768).mpr (by decide +kernel)))

theorem canonical_lift_210 : CanonicalPointSigns.pointLift field (-95051) 210 0 = some point210 := by
  have square : (14628823844745378177968216093057036768 : ZMod field) * 14628823844745378177968216093057036768 = IntegerCurveCoordinates.polynomial
      (0 : ZMod field) (-95051) 210 0 := by decide +kernel
  have smaller : (14628823844745378177968216093057036768 : ZMod field).val ≤ (-(14628823844745378177968216093057036768 : ZMod field)).val := by decide +kernel
  have lifted := CurvePointAdmission59.lift_from_root_certificate field (-95051) 210
    (by decide +kernel) 0 (14628823844745378177968216093057036768 : ZMod field) square smaller
  have normalized : AffineCanonicalCoordinates.normalize field (0 : Int) = 0 := by decide +kernel
  have ordinate : (14628823844745378177968216093057036768 : ZMod field).val = 14628823844745378177968216093057036768 := by decide +kernel
  rw [normalized, ordinate] at lifted
  unfold CanonicalPointSigns.pointLift
  rw [lifted]
  simp only [Option.bind_some]
  have valid : (ConcreteCurve.curve 210).Equation 0 14628823844745378177968216093057036768 := by decide +kernel
  rw [dif_pos valid]
  rfl

theorem projection_nonzero_210_3 : (77990141038475048516942182450823374804 : Nat) • point210 ≠ 0 := by
  decide +kernel

theorem source_bound_210_3 : (source referenceCounts (210,3)).2 ≤ 1 := by
  have cardinality : Nat.card (Point 210) = 233970423115425145550826547352470124412 :=
    selected_cardinality (210,3) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 210
    233970423115425145550826547352470124412 3 point210 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_210_3
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 210
    233970423115425145550826547352470124412 3 0 point210 (by norm_num)
    (by simpa only [show 0 % field = 0 from by decide +kernel] using canonical_lift_210) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 210
    233970423115425145550826547352470124412 3 field 0 0 ((233970423115425145550826547352470124412 / 3) • point210)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_210_11 : (21270038465038649595529686122951829492 : Nat) • point210 ≠ 0 := by
  decide +kernel

theorem source_bound_210_11 : (source referenceCounts (210,11)).2 ≤ 1 := by
  have cardinality : Nat.card (Point 210) = 233970423115425145550826547352470124412 :=
    selected_cardinality (210,11) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 210
    233970423115425145550826547352470124412 11 point210 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_210_11
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 210
    233970423115425145550826547352470124412 11 0 point210 (by norm_num)
    (by simpa only [show 0 % field = 0 from by decide +kernel] using canonical_lift_210) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 210
    233970423115425145550826547352470124412 11 field 0 0 ((233970423115425145550826547352470124412 / 11) • point210)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_210_23 : (10172627091975006328296806406629135844 : Nat) • point210 ≠ 0 := by
  decide +kernel

theorem source_bound_210_23 : (source referenceCounts (210,23)).2 ≤ 1 := by
  have cardinality : Nat.card (Point 210) = 233970423115425145550826547352470124412 :=
    selected_cardinality (210,23) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 210
    233970423115425145550826547352470124412 23 point210 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_210_23
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 210
    233970423115425145550826547352470124412 23 0 point210 (by norm_num)
    (by simpa only [show 0 % field = 0 from by decide +kernel] using canonical_lift_210) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 210
    233970423115425145550826547352470124412 23 field 0 0 ((233970423115425145550826547352470124412 / 23) • point210)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_210_31 : (7547433003723391791962146688789358852 : Nat) • point210 ≠ 0 := by
  decide +kernel

theorem source_bound_210_31 : (source referenceCounts (210,31)).2 ≤ 1 := by
  have cardinality : Nat.card (Point 210) = 233970423115425145550826547352470124412 :=
    selected_cardinality (210,31) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 210
    233970423115425145550826547352470124412 31 point210 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_210_31
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 210
    233970423115425145550826547352470124412 31 0 point210 (by norm_num)
    (by simpa only [show 0 % field = 0 from by decide +kernel] using canonical_lift_210) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 210
    233970423115425145550826547352470124412 31 field 0 0 ((233970423115425145550826547352470124412 / 31) • point210)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_210_89 : (2628881158600282534278949970252473308 : Nat) • point210 ≠ 0 := by
  decide +kernel

theorem source_bound_210_89 : (source referenceCounts (210,89)).2 ≤ 1 := by
  have cardinality : Nat.card (Point 210) = 233970423115425145550826547352470124412 :=
    selected_cardinality (210,89) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 210
    233970423115425145550826547352470124412 89 point210 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_210_89
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 210
    233970423115425145550826547352470124412 89 0 point210 (by norm_num)
    (by simpa only [show 0 % field = 0 from by decide +kernel] using canonical_lift_210) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 210
    233970423115425145550826547352470124412 89 field 0 0 ((233970423115425145550826547352470124412 / 89) • point210)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_210_4999 : (46803445312147458601885686607815588 : Nat) • point210 ≠ 0 := by
  decide +kernel

theorem source_bound_210_4999 : (source referenceCounts (210,4999)).2 ≤ 1 := by
  have cardinality : Nat.card (Point 210) = 233970423115425145550826547352470124412 :=
    selected_cardinality (210,4999) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 210
    233970423115425145550826547352470124412 4999 point210 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_210_4999
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 210
    233970423115425145550826547352470124412 4999 0 point210 (by norm_num)
    (by simpa only [show 0 % field = 0 from by decide +kernel] using canonical_lift_210) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 210
    233970423115425145550826547352470124412 4999 field 0 0 ((233970423115425145550826547352470124412 / 4999) • point210)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_210_28411 : (8235205487854181322404228902624692 : Nat) • point210 ≠ 0 := by
  decide +kernel

theorem source_bound_210_28411 : (source referenceCounts (210,28411)).2 ≤ 1 := by
  have cardinality : Nat.card (Point 210) = 233970423115425145550826547352470124412 :=
    selected_cardinality (210,28411) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 210
    233970423115425145550826547352470124412 28411 point210 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_210_28411
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 210
    233970423115425145550826547352470124412 28411 0 point210 (by norm_num)
    (by simpa only [show 0 % field = 0 from by decide +kernel] using canonical_lift_210) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 210
    233970423115425145550826547352470124412 28411 field 0 0 ((233970423115425145550826547352470124412 / 28411) • point210)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_210_45361 : (5157964399273057153740582159839292 : Nat) • point210 ≠ 0 := by
  decide +kernel

theorem source_bound_210_45361 : (source referenceCounts (210,45361)).2 ≤ 1 := by
  have cardinality : Nat.card (Point 210) = 233970423115425145550826547352470124412 :=
    selected_cardinality (210,45361) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 210
    233970423115425145550826547352470124412 45361 point210 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_210_45361
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 210
    233970423115425145550826547352470124412 45361 0 point210 (by norm_num)
    (by simpa only [show 0 % field = 0 from by decide +kernel] using canonical_lift_210) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 210
    233970423115425145550826547352470124412 45361 field 0 0 ((233970423115425145550826547352470124412 / 45361) • point210)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

def point504 : Point 504 :=
  .some 3 52160521802178376386336841615431862281 ((ConcreteCurve.curve 504).equation_iff_nonsingular.mp
    (((ConcreteCurve.curve 504).equation_iff 3 52160521802178376386336841615431862281).mpr (by decide +kernel)))

theorem canonical_lift_504 : CanonicalPointSigns.pointLift field (-95051) 504 3 = some point504 := by
  have square : (52160521802178376386336841615431862281 : ZMod field) * 52160521802178376386336841615431862281 = IntegerCurveCoordinates.polynomial
      (0 : ZMod field) (-95051) 504 3 := by decide +kernel
  have smaller : (52160521802178376386336841615431862281 : ZMod field).val ≤ (-(52160521802178376386336841615431862281 : ZMod field)).val := by decide +kernel
  have lifted := CurvePointAdmission59.lift_from_root_certificate field (-95051) 504
    (by decide +kernel) 3 (52160521802178376386336841615431862281 : ZMod field) square smaller
  have normalized : AffineCanonicalCoordinates.normalize field (3 : Int) = 3 := by decide +kernel
  have ordinate : (52160521802178376386336841615431862281 : ZMod field).val = 52160521802178376386336841615431862281 := by decide +kernel
  rw [normalized, ordinate] at lifted
  unfold CanonicalPointSigns.pointLift
  rw [lifted]
  simp only [Option.bind_some]
  have valid : (ConcreteCurve.curve 504).Equation 3 52160521802178376386336841615431862281 := by decide +kernel
  rw [dif_pos valid]
  rfl

theorem projection_nonzero_504_5 : (46794084623085029108870026228407918242 : Nat) • point504 ≠ 0 := by
  decide +kernel

theorem source_bound_504_5 : (source referenceCounts (504,5)).2 ≤ 4 := by
  have cardinality : Nat.card (Point 504) = 233970423115425145544350131142039591210 :=
    selected_cardinality (504,5) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 504
    233970423115425145544350131142039591210 5 point504 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_504_5
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 504
    233970423115425145544350131142039591210 5 3 point504 (by norm_num)
    (by simpa only [show 3 % field = 3 from by decide +kernel] using canonical_lift_504) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 504
    233970423115425145544350131142039591210 5 field 0 3 ((233970423115425145544350131142039591210 / 5) • point504)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_504_7 : (33424346159346449363478590163148513030 : Nat) • point504 ≠ 0 := by
  decide +kernel

theorem source_bound_504_7 : (source referenceCounts (504,7)).2 ≤ 4 := by
  have cardinality : Nat.card (Point 504) = 233970423115425145544350131142039591210 :=
    selected_cardinality (504,7) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 504
    233970423115425145544350131142039591210 7 point504 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_504_7
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 504
    233970423115425145544350131142039591210 7 3 point504 (by norm_num)
    (by simpa only [show 3 % field = 3 from by decide +kernel] using canonical_lift_504) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 504
    233970423115425145544350131142039591210 7 field 0 3 ((233970423115425145544350131142039591210 / 7) • point504)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_504_61 : (3835580706810248287612297231836714610 : Nat) • point504 ≠ 0 := by
  decide +kernel

theorem source_bound_504_61 : (source referenceCounts (504,61)).2 ≤ 4 := by
  have cardinality : Nat.card (Point 504) = 233970423115425145544350131142039591210 :=
    selected_cardinality (504,61) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 504
    233970423115425145544350131142039591210 61 point504 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_504_61
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 504
    233970423115425145544350131142039591210 61 3 point504 (by norm_num)
    (by simpa only [show 3 % field = 3 from by decide +kernel] using canonical_lift_504) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 504
    233970423115425145544350131142039591210 61 field 0 3 ((233970423115425145544350131142039591210 / 61) • point504)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_504_12157 : (19245736868917096779168391144364530 : Nat) • point504 ≠ 0 := by
  decide +kernel

theorem source_bound_504_12157 : (source referenceCounts (504,12157)).2 ≤ 4 := by
  have cardinality : Nat.card (Point 504) = 233970423115425145544350131142039591210 :=
    selected_cardinality (504,12157) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 504
    233970423115425145544350131142039591210 12157 point504 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_504_12157
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 504
    233970423115425145544350131142039591210 12157 3 point504 (by norm_num)
    (by simpa only [show 3 % field = 3 from by decide +kernel] using canonical_lift_504) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 504
    233970423115425145544350131142039591210 12157 field 0 3 ((233970423115425145544350131142039591210 / 12157) • point504)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_504_34693 : (6744023956285854366712308856023970 : Nat) • point504 ≠ 0 := by
  decide +kernel

theorem source_bound_504_34693 : (source referenceCounts (504,34693)).2 ≤ 4 := by
  have cardinality : Nat.card (Point 504) = 233970423115425145544350131142039591210 :=
    selected_cardinality (504,34693) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 504
    233970423115425145544350131142039591210 34693 point504 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_504_34693
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 504
    233970423115425145544350131142039591210 34693 3 point504 (by norm_num)
    (by simpa only [show 3 % field = 3 from by decide +kernel] using canonical_lift_504) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 504
    233970423115425145544350131142039591210 34693 field 0 3 ((233970423115425145544350131142039591210 / 34693) • point504)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

def point727 : Point 727 :=
  .some 0 52425059704348418274725182472099223189 ((ConcreteCurve.curve 727).equation_iff_nonsingular.mp
    (((ConcreteCurve.curve 727).equation_iff 0 52425059704348418274725182472099223189).mpr (by decide +kernel)))

theorem canonical_lift_727 : CanonicalPointSigns.pointLift field (-95051) 727 0 = some point727 := by
  have square : (52425059704348418274725182472099223189 : ZMod field) * 52425059704348418274725182472099223189 = IntegerCurveCoordinates.polynomial
      (0 : ZMod field) (-95051) 727 0 := by decide +kernel
  have smaller : (52425059704348418274725182472099223189 : ZMod field).val ≤ (-(52425059704348418274725182472099223189 : ZMod field)).val := by decide +kernel
  have lifted := CurvePointAdmission59.lift_from_root_certificate field (-95051) 727
    (by decide +kernel) 0 (52425059704348418274725182472099223189 : ZMod field) square smaller
  have normalized : AffineCanonicalCoordinates.normalize field (0 : Int) = 0 := by decide +kernel
  have ordinate : (52425059704348418274725182472099223189 : ZMod field).val = 52425059704348418274725182472099223189 := by decide +kernel
  rw [normalized, ordinate] at lifted
  unfold CanonicalPointSigns.pointLift
  rw [lifted]
  simp only [Option.bind_some]
  have valid : (ConcreteCurve.curve 727).Equation 0 52425059704348418274725182472099223189 := by decide +kernel
  rw [dif_pos valid]
  rfl

theorem projection_nonzero_727_37 : (6323524949065544474199406485355461004 : Nat) • point727 ≠ 0 := by
  decide +kernel

theorem source_bound_727_37 : (source referenceCounts (727,37)).2 ≤ 1 := by
  have cardinality : Nat.card (Point 727) = 233970423115425145545378039958152057148 :=
    selected_cardinality (727,37) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 727
    233970423115425145545378039958152057148 37 point727 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_727_37
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 727
    233970423115425145545378039958152057148 37 0 point727 (by norm_num)
    (by simpa only [show 0 % field = 0 from by decide +kernel] using canonical_lift_727) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 727
    233970423115425145545378039958152057148 37 field 0 0 ((233970423115425145545378039958152057148 / 37) • point727)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_727_67 : (3492095867394405157393702088927642644 : Nat) • point727 ≠ 0 := by
  decide +kernel

theorem source_bound_727_67 : (source referenceCounts (727,67)).2 ≤ 1 := by
  have cardinality : Nat.card (Point 727) = 233970423115425145545378039958152057148 :=
    selected_cardinality (727,67) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 727
    233970423115425145545378039958152057148 67 point727 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_727_67
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 727
    233970423115425145545378039958152057148 67 0 point727 (by norm_num)
    (by simpa only [show 0 % field = 0 from by decide +kernel] using canonical_lift_727) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 727
    233970423115425145545378039958152057148 67 field 0 0 ((233970423115425145545378039958152057148 / 67) • point727)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_727_607 : (385453744835955758723851795647696964 : Nat) • point727 ≠ 0 := by
  decide +kernel

theorem source_bound_727_607 : (source referenceCounts (727,607)).2 ≤ 1 := by
  have cardinality : Nat.card (Point 727) = 233970423115425145545378039958152057148 :=
    selected_cardinality (727,607) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 727
    233970423115425145545378039958152057148 607 point727 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_727_607
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 727
    233970423115425145545378039958152057148 607 0 point727 (by norm_num)
    (by simpa only [show 0 % field = 0 from by decide +kernel] using canonical_lift_727) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 727
    233970423115425145545378039958152057148 607 field 0 0 ((233970423115425145545378039958152057148 / 607) • point727)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem projection_nonzero_727_1979 : (118226590760699921953197594723674612 : Nat) • point727 ≠ 0 := by
  decide +kernel

theorem source_bound_727_1979 : (source referenceCounts (727,1979)).2 ≤ 1 := by
  have cardinality : Nat.card (Point 727) = 233970423115425145545378039958152057148 :=
    selected_cardinality (727,1979) (by rw [reference_plan]; decide)
  have exactOrder := CurvePointAdmission59.projected_order_from_nonzero field (-95051) 727
    233970423115425145545378039958152057148 1979 point727 cardinality (by norm_num) (by decide +kernel)
    projection_nonzero_727_1979
  have accepted := CurvePointAdmission59.test_of_lift field (-95051) 727
    233970423115425145545378039958152057148 1979 0 point727 (by norm_num)
    (by simpa only [show 0 % field = 0 from by decide +kernel] using canonical_lift_727) exactOrder
  have bounded := CurvePointAdmission59.select_within_witness field (-95051) 727
    233970423115425145545378039958152057148 1979 field 0 0 ((233970423115425145545378039958152057148 / 1979) • point727)
    (by decide +kernel) (by simpa only [Nat.zero_add] using accepted)
  exact bounded.choose_spec.2

theorem official_source_test_budget :
    ((plan referenceCounts).map (fun query => (source referenceCounts query).2)).sum ≤ 32 := by
  have bounded_210_3 := source_bound_210_3
  have bounded_210_11 := source_bound_210_11
  have bounded_210_23 := source_bound_210_23
  have bounded_210_31 := source_bound_210_31
  have bounded_210_89 := source_bound_210_89
  have bounded_210_4999 := source_bound_210_4999
  have bounded_210_28411 := source_bound_210_28411
  have bounded_210_45361 := source_bound_210_45361
  have bounded_504_5 := source_bound_504_5
  have bounded_504_7 := source_bound_504_7
  have bounded_504_61 := source_bound_504_61
  have bounded_504_12157 := source_bound_504_12157
  have bounded_504_34693 := source_bound_504_34693
  have bounded_727_37 := source_bound_727_37
  have bounded_727_67 := source_bound_727_67
  have bounded_727_607 := source_bound_727_607
  have bounded_727_1979 := source_bound_727_1979
  rw [reference_plan]
  simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil]
  omega

end Cryptopals.CurvePointPrefixes59
