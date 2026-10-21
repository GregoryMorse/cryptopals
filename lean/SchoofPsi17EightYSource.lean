import SchoofPsi17EightXMeaning

/-! The literal source doubling's Y coordinate, before replacing its
    fourth-point inputs by checked polynomial representatives. -/
namespace Cryptopals.SchoofPsi17EightYSource

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint denotePair)
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofProjective

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem eighth_y_source_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    let q4 := denotePoint hom x y four
    let raw8 := denotePoint hom x y (sourceDouble curveA four)
    let m := 3 * q4.x ^ 2 +
      hom (-95051 : ZMod field) * (q4.z ^ 2) ^ 2
    let s := 4 * q4.x * q4.y ^ 2
    raw8.y = m * (s - (m ^ 2 - 2 * s)) - 8 * q4.y ^ 4 := by
  let q4 := denotePoint hom x y four
  let raw8 := denotePoint hom x y (sourceDouble curveA four)
  have source :=
    Cryptopals.SchoofPsi13RawMeaning.source_double_at_curve
      hom x y curve curveA four
  have a : denotePair hom x y curveA =
      hom (-95051 : ZMod field) :=
    Cryptopals.SchoofPsi13JacobianMeaning.scalar_at_root
      hom x y (-95051)
  rw [a] at source
  have sourceY := congrArg (fun p : Point K => p.y) source
  simp only [Cryptopals.SchoofProjective.double] at sourceY
  convert sourceY using 1 <;> ring

end Cryptopals.SchoofPsi17EightYSource
