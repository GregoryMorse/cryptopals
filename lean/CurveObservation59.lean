import CanonicalScalarArithmetic
import CanonicalPointSigns

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CurveObservation59
open AffinePointArithmetic AffineCanonicalCoordinates

variable (p : Nat) [Fact (Nat.Prime p)] (a b : Int)

abbrev Point := (curve (a : ZMod p) (b : ZMod p)).Point

/-- Both coordinates, with a distinct infinity tag, are the shared value. -/
def fullKey (point : Point p a b) : Option (Nat × Nat) := pointCoordinates p point

theorem full_key_injective : Function.Injective (fullKey p a b) :=
  point_coordinates_injective p (a : ZMod p) (b : ZMod p)

theorem full_key_eq_iff (left right : Point p a b) :
    fullKey p a b left = fullKey p a b right ↔ left = right :=
  (full_key_injective p a b).eq_iff

theorem full_key_sign (point : Point p a b) :
    fullKey p a b point = fullKey p a b (-point) ↔ point = -point :=
  full_key_eq_iff p a b point (-point)

theorem coordinate_key_sign (point : Point p a b) :
    CanonicalPointSigns.coordinate p a b (-point) = CanonicalPointSigns.coordinate p a b point :=
  CanonicalPointSigns.coordinate_neg p a b point

/-- The common-a manual program executes on the submitted point's curve.
Its runtime arguments contain no b; the theorem derives the actual result. -/
theorem wrong_curve_scalar (point : Point p a b) (secret : Nat) :
    CanonicalScalarArithmetic.natural p (a : ZMod p) (fullKey p a b point) secret =
      .ok (fullKey p a b (secret • point)) :=
  CanonicalScalarArithmetic.natural_exact p (a : ZMod p) (b : ZMod p) point secret

theorem observed_derived_tag {Key Tag : Type} (derive : Option (Nat × Nat) → Key)
    (mac : Key → Tag) (point : Point p a b) (secret : Nat) :
    (CanonicalScalarArithmetic.natural p (a : ZMod p) (fullKey p a b point) secret).map
      (fun encoded => mac (derive encoded)) = .ok (mac (derive (fullKey p a b (secret • point)))) := by
  rw [wrong_curve_scalar]
  rfl

theorem distinct_residue_encodings (base : Point p a b) (order left right : Nat)
    (exactOrder : addOrderOf base = order) (leftWithin : left < order) (rightWithin : right < order)
    (different : left ≠ right) : fullKey p a b (left • base) ≠ fullKey p a b (right • base) := by
  intro same
  have equal := (full_key_injective p a b) same
  apply different
  apply nsmul_injOn_Iio_addOrderOf (x := base)
  · change left < addOrderOf base
    simpa only [exactOrder] using leftWithin
  · change right < addOrderOf base
    simpa only [exactOrder] using rightWithin
  · exact equal

end Cryptopals.CurveObservation59
