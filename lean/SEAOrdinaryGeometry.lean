import SEAOrdinaryTrace
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Frobenius.Supersingular
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Hom.Ordinary

/-! The geometric ordinary-reduction gate used before Atkin restrictions.
The premise is the actual point-count trace or its verified auxiliary
residue, not a supplied Boolean classification. Supersingularity is the
absence of nonzero characteristic torsion over an algebraic closure.
The attributed geometric sources are pinned in TauCeti/UPSTREAM.json.
-/
namespace Cryptopals.SEAOrdinaryGeometry

open Cryptopals.QuadraticTwistCount

theorem actual_trace_eq_frobeniusTrace (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic] :
    SchoofGeneralFrobenius.actualTrace p a b =
      (shortCurve (a : ZMod p) (b : ZMod p)).frobeniusTrace := by
  simp only [SchoofGeneralFrobenius.actualTrace,
    WeierstrassCurve.frobeniusTrace_eq_card_point, Nat.card_eq_fintype_card, ZMod.card]

theorem ordinary_iff_trace_nonzero_mod (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic] :
    (shortCurve (a : ZMod p) (b : ZMod p)).IsOrdinary p ↔
      (SchoofGeneralFrobenius.actualTrace p a b : ZMod p) ≠ 0 := by
  rw [WeierstrassCurve.isOrdinary_iff_not_dvd_frobeniusTrace,
    ← actual_trace_eq_frobeniusTrace p a b,
    ← ZMod.intCast_zmod_eq_zero_iff_dvd]

theorem ordinary_from_nonzero_auxiliary_residue (p ell : Nat) [Fact (Nat.Prime p)]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (large : 4 < p)
    (nonzero : (SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) ≠ 0) :
    (shortCurve (a : ZMod p) (b : ZMod p)).IsOrdinary p := by
  apply (ordinary_iff_trace_nonzero_mod p a b).mpr
  exact SEAOrdinaryTrace.actual_trace_prime_to_characteristic p ell a b large nonzero

theorem supersingular_iff_zero_actual_trace (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (large : 4 < p) :
    (shortCurve (a : ZMod p) (b : ZMod p)).IsSupersingular p ↔
      SchoofGeneralFrobenius.actualTrace p a b = 0 := by
  rw [actual_trace_eq_frobeniusTrace]
  exact WeierstrassCurve.isSupersingular_iff_frobeniusTrace_eq_zero p _
    (by simp [Nat.card_eq_fintype_card, ZMod.card]) (by omega)

theorem endomorphisms_commute_from_nonzero_residue (p ell : Nat) [Fact (Nat.Prime p)]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (large : 4 < p)
    (nonzero : (SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) ≠ 0)
    (f g : TauCeti.Isogeny.Hom
      (shortCurve (a : ZMod p) (b : ZMod p)) (shortCurve (a : ZMod p) (b : ZMod p))) :
    f*g = g*f := by
  exact WeierstrassCurve.mul_comm_of_isOrdinary
    (ordinary_from_nonzero_auxiliary_residue p ell a b large nonzero) f g

end Cryptopals.SEAOrdinaryGeometry
