import SEAEtaHostRow

/-! The host computes the exceptional scalar using its ordinary finite
power routine on a one-cell series `[ell]`. This is exactly `ell^(s*i)`;
the separate analytic obligation is to justify why that scalar occurs in
the true eta-conjugate transformation. -/

namespace Cryptopals.SEAEtaExceptionalScale

open Cryptopals.SEAEtaHostRow Cryptopals.SEAEtaPowerStreams
open Cryptopals.SEAEtaPhase Cryptopals.SEAEtaConjugates
open Cryptopals.SEAEtaFormalUnit Cryptopals.SEAEtaFormalLaurent

variable {F : Type*} [Field F]

def scalarBase (ell : Nat) (n : Nat) : F :=
  if n = 0 then (ell : F) else 0

def sourceScale (ell s i : Nat) : F :=
  finitePowerStream (scalarBase (F := F) ell) 1 (s*i) 0

theorem finite_constant_power_zero (c : F) (i : Nat) :
    finitePowerStream (fun n => if n = 0 then c else 0) 1 i 0 = c^i := by
  induction i with
  | zero => simp [finitePowerStream, finitePrefix, oneStream]
  | succ i ih =>
      simp [finitePowerStream, finitePrefix, convolutionCoefficient,
        ih, pow_succ]

theorem source_scale_value (ell s i : Nat) :
    sourceScale (F := F) ell s i = (ell : F)^(s*i) := by
  exact finite_constant_power_zero (ell : F) (s*i)

/-- Instantiate the exact host row with the scalar produced by the source's
one-cell power calculation. The analytic eta-transformation explanation of
this scalar is not a premise and is not claimed here. -/
theorem source_host_row_with_scale (zeta : Fˣ)
    (ell s v i n precision : Nat)
    (primitive : IsPrimitiveRoot zeta ell)
    (positiveEll : 0 < ell) (positivePrecision : 0 < precision)
    (inside : n < precision) :
    let exponent : Int := (n : Int)-((i*v/ell : Nat) : Int)
    (∑ r ∈ Finset.range ell,
      twistedConjugate zeta (i*v) r
        (finitePowerStream
          (sourceUnitCell (R := F) (ell*precision) ell s)
          (ell*precision) i)).coeff ((ell : Int)*exponent) +
      (exceptionalConjugate (i*v) (sourceScale (F := F) ell s i)
        (finitePowerStream
          (sourceReciprocal (F := F) ell s precision)
          precision i)).coeff exponent =
      (ell : F)*PowerSeries.coeff (sourceIndex ell v i n)
        (((formalQuotient (R := F) ell)^(2*s))^i) +
        if (i*v : Int) ≤ exponent then
          (ell : F)^(s*i)*
            PowerSeries.coeff (exponent-(i*v : Int)).toNat
              ((formalPower (inverseUnitCoefficient
                (exactUnit (F := F) ell s)))^i) else 0 := by
  rw [source_scale_value]
  exact source_host_row zeta ell s v i n precision primitive
    positiveEll positivePrecision inside ((ell : F)^(s*i))

end Cryptopals.SEAEtaExceptionalScale
