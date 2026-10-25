import CanonicalResidueCompletion
import ConcreteProjectiveIntegerLadder
import TwistSignedCRT

set_option autoImplicit false

/-! The complete canonical-lift/residue computation on the published curve,
for every scalar in the full base-order interval. Both public signs and
the finite deterministic completion are included. No transcript or tag law
is asserted: unsigned residues here are the mathematical minimum residues. -/
namespace Cryptopals.ConcreteCanonicalResidueCompletion

open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteChallenge60Sign
open Cryptopals.CanonicalPointSigns
open Cryptopals.CanonicalResidueCompletion

abbrev modulus : Nat := 233970423115425145524320034830162017933
abbrev period : Nat := 29246302889428143187362802287225875743
abbrev stride : Nat := 37220200115549684379403037

private instance : Fact (Nat.Prime modulus) := ⟨PrattField.published_field_prime_literal⟩
private instance : (AffinePointArithmetic.curve ((-95051 : Int) : ZMod modulus) ((11279326 : Int) : ZMod modulus)).IsElliptic := by
  convert ConcreteCurve.base_elliptic using 1 <;>
    norm_num [AffinePointArithmetic.curve, ConcreteCurve.curve, ConcreteCurve.F] <;> rfl

abbrev CPoint := CanonicalPointSigns.Point modulus (-95051) 11279326
def base : CPoint := challenge60BasePoint

def publicCoordinate (value : Nat) : Nat := ProjectiveIntegerLadder.ladder modulus 534 4 value 128
def shortInput (value : Nat) : Int := (publicCoordinate value : Int) + 178

theorem base_order : addOrderOf base = period := challenge60_base_exact_order

theorem stride_positive : 0 < stride := by decide
theorem stride_safe : 2 * stride ≤ period := by decide

theorem public_scalar_width (value : Nat) (within : value < period) : value < 2 ^ 128 := by
  have fits : period < 2 ^ 128 := by decide
  omega

theorem montgomery_scalar_nonzero (value : Nat) (positive : 0 < value) (within : value < period) :
    value • publishedMontgomeryBase ≠ 0 := by
  intro zero
  have equal : value • publishedMontgomeryBase = 0 • publishedMontgomeryBase := by simpa only [zero_nsmul] using zero
  have same := ConcreteChallenge60ScalarGeometry.scalar_injective within (by decide) equal
  omega

theorem public_short_coordinate (value : Nat) (positive : 0 < value) (within : value < period) :
    coordinate modulus (-95051) 11279326 (value • base) =
      some (AffineCanonicalCoordinates.normalize modulus (shortInput value)) := by
  have law := ConcreteProjectiveIntegerLadder.base_scalar_field value 128 (public_scalar_width value within)
  have nonzero := montgomery_scalar_nonzero value positive within
  change coordinate modulus (-95051) 11279326 (value • challenge60BasePoint) = _
  rw [← published_scalar_point_shift value]
  cases pointEq : value • publishedMontgomeryBase with
  | zero => exact (nonzero pointEq).elim
  | some u y valid =>
      have publicField : (publicCoordinate value : F) = u := by
        simpa only [publicCoordinate, pointEq, MontgomeryLadder.groupX, Option.getD_some] using law
      change some (u + 178).val = _
      apply congrArg some
      rw [AffineCanonicalCoordinates.normalize_value]
      have castSum : (shortInput value : F) = u + 178 := by
        simp only [shortInput, Int.cast_add, Int.cast_natCast, Int.cast_ofNat, publicField]
      exact (congrArg ZMod.val castSum).symm

theorem source_lifts_complete (value : Nat) (positive : 0 < value) (within : value < period) :
    value • base ∈ points modulus (-95051) 11279326 (shortInput value) :=
  (points_exact modulus (-95051) 11279326 (by decide) _ _).2 (public_short_coordinate value positive within)

noncomputable def finish (value : Nat) (residues : List Nat) (proposals : CPoint → Nat → Option Nat) : Option Nat × Nat :=
  complete modulus (-95051) 11279326 base period stride (shortInput value) residues proposals

theorem completion_returns_sign (value : Nat) (residues : List Nat) (proposals : CPoint → Nat → Option Nat)
    (positive : 0 < value) (within : value < period)
    (canonical : ∀ residue ∈ residues, residue < stride) (represented : value % stride ∈ residues) :
    ∃ candidate, (finish value residues proposals).1 = some candidate ∧ candidate < period ∧
      (candidate = value ∨ candidate = period - value) := by
  obtain ⟨candidate, found, bounded, signs⟩ := complete_scalar_class modulus (-95051) 11279326 (by decide)
    base period stride (shortInput value) residues proposals value base_order stride_positive within canonical stride_safe
    represented (public_short_coordinate value positive within)
  exact ⟨candidate, found, bounded, signs.imp_right And.right⟩

theorem narrowed_count (value : Nat) (residues : List Nat) (proposals : CPoint → Nat → Option Nat)
    (short : residues.length ≤ 2) : (finish value residues proposals).2 ≤ 4 := by
  have bound := complete_count modulus (-95051) 11279326 base period stride (shortInput value) residues proposals
  change (finish value residues proposals).2 ≤ 2 * residues.length at bound
  omega

def inputs (value : Nat) : List SubgroupCrt57.Congruence :=
  TwistSignedCRT.factors.map fun factor => ((TwistUnsignedOracle.unsignedResidue factor value : Int), factor)

theorem inputs_nonempty (value : Nat) : inputs value ≠ [] := by simp [inputs, TwistSignedCRT.factors]

theorem inputs_positive (value : Nat) : GeneralizedCrtCorrectness.PositiveModuli (inputs value) := by
  intro entry member
  obtain ⟨factor, included, rfl⟩ := List.mem_map.1 member
  exact Nat.pos_of_ne_zero (TwistSignedCRT.factors_nonzero factor included)

theorem inputs_period (value : Nat) : SubgroupCrt57.periodFrom (inputs value) 1 = stride := by
  norm_num [inputs, TwistSignedCRT.factors, SubgroupCrt57.periodFrom, stride]

theorem inputs_signed (value : Nat) : SignedCongruenceEnumeration.SignedSatisfies (value : Int) (inputs value) := by
  intro entry member
  obtain ⟨factor, included, rfl⟩ := List.mem_map.1 member
  have positive := Nat.pos_of_ne_zero (TwistSignedCRT.factors_nonzero factor included)
  let residue := value % factor
  have residueWithin : residue < factor := Nat.mod_lt value positive
  have reduction : (value : Int) ≡ (residue : Int) [ZMOD (factor : Int)] := by
    simpa only [residue, Int.natCast_mod] using (Int.mod_modEq (value : Int) (factor : Int)).symm
  by_cases sign : residue ≤ factor - residue
  · apply Or.inl
    have unsigned : TwistUnsignedOracle.unsignedResidue factor value = residue := by
      change min residue (factor - residue) = residue
      exact min_eq_left sign
    simpa only [unsigned] using reduction
  · apply Or.inr
    have smaller : factor - residue ≤ residue := by omega
    have negative : -(↑(factor - residue) : Int) = (residue : Int) - factor := by omega
    have factorZero : (factor : Int) ≡ 0 [ZMOD (factor : Int)] := by simp [Int.ModEq]
    have shifted : (residue : Int) ≡ (residue : Int) - factor [ZMOD (factor : Int)] := by
      simpa only [sub_zero] using ((Int.ModEq.refl (residue : Int)).sub factorZero).symm
    have unsigned : TwistUnsignedOracle.unsignedResidue factor value = factor - residue := by
      change min residue (factor - residue) = factor - residue
      exact min_eq_right smaller
    simpa only [unsigned, negative] using reduction.trans shifted

theorem all_crt_represented (value : Nat) :
    value % stride ∈ SignedCrtRepresentatives.representatives (inputs value) := by
  rw [← inputs_period value]
  exact (SignedCrtRepresentatives.representatives_exact (inputs value) value
    (inputs_nonempty value) (inputs_positive value)).2 (inputs_signed value)

theorem all_crt_canonical (value residue : Nat)
    (member : residue ∈ SignedCrtRepresentatives.representatives (inputs value)) : residue < stride := by
  rw [← inputs_period value]
  exact SignedCrtRepresentatives.representatives_bounded (inputs value) residue (inputs_positive value) member

theorem all_crt_completion (value : Nat) (proposals : CPoint → Nat → Option Nat)
    (positive : 0 < value) (within : value < period) :
    ∃ candidate,
      (finish value (SignedCrtRepresentatives.representatives (inputs value)) proposals).1 = some candidate ∧
      candidate < period ∧ (candidate = value ∨ candidate = period - value) :=
  completion_returns_sign value _ proposals positive within
    (fun residue member => all_crt_canonical value residue member) (all_crt_represented value)

theorem all_crt_count (value : Nat) (proposals : CPoint → Nat → Option Nat) :
    (finish value (SignedCrtRepresentatives.representatives (inputs value)) proposals).2 ≤ 256 := by
  have count := SignedCrtRepresentatives.representatives_count_le (inputs value)
  have bound := complete_count modulus (-95051) 11279326 base period stride (shortInput value)
    (SignedCrtRepresentatives.representatives (inputs value)) proposals
  have inputLength : (inputs value).length = 7 := by simp [inputs, TwistSignedCRT.factors]
  rw [inputLength] at count
  change (finish value (SignedCrtRepresentatives.representatives (inputs value)) proposals).2 ≤
    2 * (SignedCrtRepresentatives.representatives (inputs value)).length at bound
  norm_num only [Nat.reducePow] at count
  omega

theorem maximum_interval (residue : Nat) : BoundedResidueCompletion.upper period stride residue ≤ 785764257006 := by
  have divided := Nat.div_le_div_right (Nat.sub_le (period - 1) residue) (c := stride)
  have exact : (period - 1) / stride = 785764257006 := by decide
  exact divided.trans_eq exact

theorem maximum_width (residue : Nat) : Nat.sqrt (BoundedResidueCompletion.upper period stride residue) + 1 ≤ 886434 :=
  MontgomeryTwist.published_bsgs_width_bound residue

end Cryptopals.ConcreteCanonicalResidueCompletion
