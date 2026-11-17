import CurveObservation59
import FactoredGroupOrder
import CoordinateSourceScan
import Mathlib.GroupTheory.Perm.Cycle.Type

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CurvePointAdmission59

/-- Cardinality alone does not make a group cyclic. A prime occurring once
in its cardinality nevertheless has a surviving cofactor projection. -/
theorem projected_witness {G : Type} [Group G] [Finite G] (total order : Nat)
    (cardinality : Nat.card G = total) (prime : order.Prime) (divides : order ∣ total)
    (coprime : order.Coprime (total / order)) :
    ∃ point : G, orderOf point = order ∧ orderOf (point ^ (total / order)) = order := by
  let : Fact order.Prime := ⟨prime⟩
  obtain ⟨point, exactOrder⟩ := exists_prime_orderOf_dvd_card' (G := G) order (by simpa only [cardinality] using divides)
  refine ⟨point, exactOrder, ?_⟩
  have relative : (orderOf point).Coprime (total / order) := by simpa only [exactOrder] using coprime
  exact (relative.orderOf_pow).trans exactOrder

open AffinePointArithmetic AffineCanonicalCoordinates

variable (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
variable [(curve (a : ZMod p) (b : ZMod p)).IsElliptic]
abbrev Point := (curve (a : ZMod p) (b : ZMod p)).Point

local instance : Finite (Point p a b) :=
  Finite.of_injective (encode (a := (a : ZMod p)) (b := (b : ZMod p)))
    (encode_injective (a : ZMod p) (b : ZMod p))

noncomputable def test (total order input : Nat) : Option (Point p a b) := by
  classical
  exact (CanonicalPointSigns.pointLift p a b (input % p : Nat)).bind fun point =>
    let projected := (total / order) • point
    if FactoredGroupOrder.screen (Multiplicative.ofAdd projected) order [order]
      then some projected else none

noncomputable def select (total order fuel start : Nat) : Option (Point p a b × Nat) × Nat :=
  CoordinateSourceScan.scan (test p a b total order) fuel start

theorem test_exact_order (total order input : Nat) (prime : order.Prime) (point : Point p a b)
    (found : test p a b total order input = some point) : addOrderOf point = order := by
  classical
  obtain ⟨original, _, final⟩ := Option.bind_eq_some_iff.mp found
  dsimp only at final
  split at final
  · rename_i accepted
    cases final
    change orderOf (Multiplicative.ofAdd _) = order
    exact (FactoredGroupOrder.screen_iff_exact_order _ order [order] prime.pos (by simp)
      (by
        intro value member
        have same : value = order := by simpa using member
        simpa only [same] using prime)).mp accepted
  · cases final

theorem test_of_lift (total order input : Nat) (point : Point p a b) (prime : order.Prime)
    (lifted : CanonicalPointSigns.pointLift p a b (input % p : Nat) = some point)
    (exactOrder : addOrderOf ((total / order) • point) = order) :
    test p a b total order input = some ((total / order) • point) := by
  classical
  have screened : FactoredGroupOrder.screen (Multiplicative.ofAdd ((total / order) • point)) order [order] = true :=
    (FactoredGroupOrder.screen_iff_exact_order _ order [order] prime.pos (by simp)
      (by
        intro value member
        have same : value = order := by simpa using member
        simpa only [same] using prime)).mpr exactOrder
  unfold test
  rw [lifted]
  simp only [Option.bind_some, screened, ↓reduceIte]

omit [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] in
theorem manual_projection (total order : Nat) (point : Point p a b) :
    CanonicalScalarArithmetic.natural p (a : ZMod p) (CurveObservation59.fullKey p a b point) (total / order) =
      .ok (CurveObservation59.fullKey p a b ((total / order) • point)) := by
  exact CurveObservation59.wrong_curve_scalar p a b point (total / order)

theorem select_work (total order fuel start : Nat) : (select p a b total order fuel start).2 ≤ fuel :=
  CoordinateSourceScan.scan_count_le _ fuel start

omit [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] in
theorem projected_order_from_nonzero (total order : Nat) (point : Point p a b)
    (cardinality : Nat.card (Point p a b) = total) (prime : order.Prime) (divides : order ∣ total)
    (nonzero : (total / order) • point ≠ 0) : addOrderOf ((total / order) • point) = order := by
  let : Fact order.Prime := ⟨prime⟩
  apply addOrderOf_eq_prime _ nonzero
  rw [← mul_nsmul, Nat.div_mul_cancel divides, ← cardinality]
  exact card_nsmul_eq_zero'

theorem select_exact_order (total order fuel start : Nat) (prime : order.Prime)
    (point : Point p a b) (next : Nat) (found : (select p a b total order fuel start).1 = some (point, next)) :
    addOrderOf point = order := by
  obtain ⟨_, _, accepted, _, _, _⟩ := CoordinateSourceScan.success_details _ fuel start point next found
  exact test_exact_order p a b total order _ prime point accepted

theorem test_mod (total order input : Nat) : test p a b total order (input % p) = test p a b total order input := by
  classical
  simp only [test, Nat.mod_mod]

omit [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] in
/-- A public square and a canonical-sign check certify the result of the
manual root program without replaying its search inside the kernel. -/
theorem lift_from_root_certificate (large : 2 < p) (input : Nat) (ordinate : ZMod p)
    (square : ordinate * ordinate = IntegerCurveCoordinates.polynomial
      (0 : ZMod p) (a : ZMod p) (b : ZMod p) (input : ZMod p))
    (smaller : ordinate.val ≤ (-ordinate).val) :
    IntegerCurveCoordinates.lift p 0 a b input = some (normalize p input, ordinate.val) := by
  have fieldSquare : ordinate * ordinate = (IntegerCurveCoordinates.rhs p 0 a b input : ZMod p) := by
    rw [IntegerCurveCoordinates.rhs_field]
    simpa only [Int.cast_zero, Int.cast_natCast] using square
  have root := CanonicalRootSource.root_of_canonical_solution p large _ ordinate fieldSquare smaller
  simpa only [IntegerCurveCoordinates.lift, IntegerCurveCoordinates.root, Option.map_some] using
    congrArg (Option.map (fun value => (normalize p (input : Int), value))) root

theorem select_within_witness (total order fuel start offset : Nat) (point : Point p a b)
    (before : offset < fuel) (accepted : test p a b total order (start + offset) = some point) :
    ∃ result, (select p a b total order fuel start).1 = some result ∧
      (select p a b total order fuel start).2 ≤ offset + 1 := by
  classical
  cases returned : (select p a b total order fuel start).1 with
  | none =>
      have rejected := (CoordinateSourceScan.none_iff (test p a b total order) fuel start).mp returned offset before
      rw [accepted] at rejected
      cases rejected
  | some result =>
      obtain ⟨chosen, _, _, _, count, earlier⟩ := CoordinateSourceScan.success_details
        (test p a b total order) fuel start result.1 result.2 returned
      have bound : chosen ≤ offset := by
        by_contra notBefore
        have rejected := earlier offset (by omega)
        rw [accepted] at rejected
        cases rejected
      exact ⟨result, rfl, by change (CoordinateSourceScan.scan _ _ _).2 ≤ _; omega⟩

/-- Cauchy's point is a proof witness only. The program independently scans
canonical roots and tests their actual cofactor projections. Either root sign
has the same order, so the canonical root cannot discard the witness. -/
theorem accepted_coordinate_exists (total order : Nat) (large : 2 < p)
    (cardinality : Nat.card (Point p a b) = total) (prime : order.Prime)
    (divides : order ∣ total) (coprime : order.Coprime (total / order)) :
    ∃ input < p, ∃ point, test p a b total order input = some point := by
  classical
  obtain ⟨element, originalOrder, projectedOrder⟩ := projected_witness
    (G := Multiplicative (Point p a b)) total order cardinality prime divides coprime
  let original : Point p a b := element.toAdd
  have notZero : original ≠ 0 := by
    intro zero
    have one : element = 1 := congrArg Multiplicative.ofAdd zero
    rw [one, orderOf_one] at originalOrder
    exact prime.ne_one originalOrder.symm
  have projection : addOrderOf ((total / order) • original) = order := by
    change orderOf (element ^ (total / order)) = order
    exact projectedOrder
  have affine : ∃ input < p, CanonicalPointSigns.coordinate p a b original = some input := by
    cases value : original with
    | zero => exact False.elim (notZero value)
    | some x y valid => exact ⟨x.val, ZMod.val_lt x, rfl⟩
  obtain ⟨input, within, coordinate⟩ := affine
  have normalized : CanonicalPointSigns.coordinate p a b original = some (normalize p (input : Int)) := by
    simpa only [normalize_value, Int.cast_natCast, ZMod.val_natCast, Nat.mod_eq_of_lt within] using coordinate
  obtain ⟨lifted, found, sameCoordinate⟩ := CanonicalPointSigns.lift_exists_of_point p a b large input original normalized
  have signs := (CanonicalPointSigns.coordinate_eq_iff_sign p a b lifted original).mp (sameCoordinate.trans normalized.symm)
  have liftedOrder : addOrderOf ((total / order) • lifted) = order := by
    rcases signs with same | opposite
    · rw [same]
      exact projection
    · rw [opposite, neg_nsmul, addOrderOf_neg]
      exact projection
  refine ⟨input, within, (total / order) • lifted, ?_⟩
  exact test_of_lift p a b total order input lifted prime
    (by simpa only [Nat.mod_eq_of_lt within] using found) liftedOrder

theorem select_complete (total order start : Nat) (large : 2 < p)
    (cardinality : Nat.card (Point p a b) = total) (prime : order.Prime)
    (divides : order ∣ total) (coprime : order.Coprime (total / order)) :
    (select p a b total order p start).1 ≠ none := by
  classical
  obtain ⟨input, within, point, found⟩ := accepted_coordinate_exists p a b total order large cardinality prime divides coprime
  have existsInScan := CoordinateSourceScan.canonical_coverage p start input (test p a b total order)
    (Fact.out : Nat.Prime p).pos within point found
  have periodic : (fun coordinate => test p a b total order (coordinate % p)) = test p a b total order := by
    funext coordinate
    exact test_mod p a b total order coordinate
  simpa only [select, periodic] using existsInScan

theorem select_complete_with_work (total order start : Nat) (large : 2 < p)
    (cardinality : Nat.card (Point p a b) = total) (prime : order.Prime)
    (divides : order ∣ total) (coprime : order.Coprime (total / order)) :
    ∃ point next, (select p a b total order p start).1 = some (point, next) ∧
      addOrderOf point = order ∧ (select p a b total order p start).2 ≤ p := by
  have present := select_complete p a b total order start large cardinality prime divides coprime
  cases returned : (select p a b total order p start).1 with
  | none => exact (present returned).elim
  | some pair =>
      exact ⟨pair.1, pair.2, rfl, select_exact_order p a b total order p start prime pair.1 pair.2 returned,
        select_work p a b total order p start⟩

end Cryptopals.CurvePointAdmission59
