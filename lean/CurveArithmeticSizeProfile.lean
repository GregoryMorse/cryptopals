import CurveArithmeticExpressionRules
import Mathlib.Tactic.Linarith

set_option autoImplicit false
set_option Elab.async false

/-! Multivariate sizes of the original public inputs. Effective matching
and raw signed-input width are separate parameters, including on rejected
negative inputs. No parameter is an observed run length or successful fee. -/
namespace Cryptopals.CurveArithmeticSizeProfile

structure Sizes where
  fieldBits : Nat
  signedHeight : Nat
  verification : Nat
  matching : Nat
  rawMatchingWidth : Nat
  admissionRounds : Nat
  samplerCap : Nat

def Sizes.radius (s : Sizes) : Nat :=
  s.fieldBits+s.signedHeight+s.verification+s.matching+s.rawMatchingWidth+s.admissionRounds+s.samplerCap+1

theorem radius_positive (s : Sizes) : 1 ≤ s.radius := by unfold Sizes.radius; omega

theorem fields_bounded (s : Sizes) :
    s.fieldBits ≤ s.radius ∧ s.signedHeight ≤ s.radius ∧ s.verification ≤ s.radius ∧
    s.matching ≤ s.radius ∧ s.rawMatchingWidth ≤ s.radius ∧ s.admissionRounds ≤ s.radius ∧
    s.samplerCap ≤ s.radius := by unfold Sizes.radius; omega

def signedHeight (p : Nat) (a b : Int) : Nat := max p.size (max a.natAbs.size b.natAbs.size)+4

def matchingValue (p : Nat) (raw : Option Int) : Int := raw.getD (p.size*p.size : Nat)

def rawWidth (raw : Option Int) : Nat := (raw.map (fun value => value.natAbs.size)).getD 0

def original (p : Nat) (a b : Int) (raw : Option Int) (verification rounds cap : Nat) : Sizes where
  fieldBits := p.size
  signedHeight := signedHeight p a b
  verification := verification
  matching := (matchingValue p raw).toNat
  rawMatchingWidth := rawWidth raw
  admissionRounds := rounds
  samplerCap := cap

def radius (p : Nat) (a b : Int) (raw : Option Int) (verification rounds cap : Nat) : Nat :=
  (original p a b raw verification rounds cap).radius

theorem original_fields (p : Nat) (a b : Int) (raw : Option Int) (verification rounds cap : Nat) :
    p.size ≤ radius p a b raw verification rounds cap ∧
    signedHeight p a b ≤ radius p a b raw verification rounds cap ∧
    verification ≤ radius p a b raw verification rounds cap ∧
    (matchingValue p raw).toNat ≤ radius p a b raw verification rounds cap ∧
    rawWidth raw ≤ radius p a b raw verification rounds cap ∧
    rounds ≤ radius p a b raw verification rounds cap ∧
    cap ≤ radius p a b raw verification rounds cap :=
  fields_bounded (original p a b raw verification rounds cap)

theorem coefficient_widths (p : Nat) (a b : Int) (raw : Option Int) (verification rounds cap : Nat) :
    a.natAbs.size ≤ radius p a b raw verification rounds cap ∧
    b.natAbs.size ≤ radius p a b raw verification rounds cap := by
  have height := (original_fields p a b raw verification rounds cap).2.1
  unfold signedHeight at height
  omega

theorem raw_width_bound (p : Nat) (a b value : Int) (raw : Option Int) (verification rounds cap : Nat)
    (present : raw = some value) : value.natAbs.size ≤ radius p a b raw verification rounds cap := by
  have bound := (original_fields p a b raw verification rounds cap).2.2.2.2.1
  simpa only [present, rawWidth, Option.map_some, Option.getD_some] using bound

theorem default_matching (p : Nat) : (matchingValue p none).toNat = p.size*p.size := rfl

theorem supplied_matching (p : Nat) (value : Int) : (matchingValue p (some value)).toNat = value.toNat := rfl

theorem signed_height_canonical (p : Nat) (a b : Int)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size) : signedHeight p a b = p.size+4 := by
  unfold signedHeight
  omega

theorem canonical_default_radius (p : Nat) (a b : Int) (verification rounds cap : Nat)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size) :
    radius p a b none verification rounds cap = p.size^2+2*p.size+verification+rounds+cap+5 := by
  unfold radius original Sizes.radius
  rw [signed_height_canonical p a b left right]
  simp only [matchingValue, Option.getD_none, Int.toNat_natCast, rawWidth, Option.map_none, Nat.add_zero]
  ring

theorem canonical_default_polynomial (p : Nat) (a b : Int) (verification rounds cap : Nat)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size) :
    radius p a b none verification rounds cap ≤ (verification+rounds+cap+5)*(p.size+1)^2 := by
  rw [canonical_default_radius p a b verification rounds cap left right]
  have base : 1 ≤ (p.size+1)^2 := CurveArithmeticSubstitutionModel.one_le_power p.size 2
  have scaled := Nat.mul_le_mul_left (verification+rounds+cap+4) base
  nlinarith

def classicalRadius (p height rounds cap : Nat) : Nat := p.size+height+rounds+cap+1

theorem classical_fields (p height rounds cap : Nat) :
    p.size ≤ classicalRadius p height rounds cap ∧ height ≤ classicalRadius p height rounds cap ∧
    rounds ≤ classicalRadius p height rounds cap ∧ cap ≤ classicalRadius p height rounds cap := by
  unfold classicalRadius
  omega

end Cryptopals.CurveArithmeticSizeProfile
