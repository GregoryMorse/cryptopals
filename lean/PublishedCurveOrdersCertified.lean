import ConcreteChallenge60OrderElementary
import ConcreteCurve210Elementary
import ConcreteCurve504Elementary
import ConcreteCurve727Elementary

/-! Unconditional Mathlib cardinalities for the four published Challenge 59
    curves and the Challenge 60 quadratic twist. -/
namespace Cryptopals.PublishedCurveOrdersCertified

open Cryptopals.ConcreteCurve
open Cryptopals.QuadraticTwistCount

theorem all_published_orders :
    Nat.card (curve 11279326).Point =
      233970423115425145498902418297807005944 ∧
    Nat.card (curve 210).Point =
      233970423115425145550826547352470124412 ∧
    Nat.card (curve 504).Point =
      233970423115425145544350131142039591210 ∧
    Nat.card (curve 727).Point =
      233970423115425145545378039958152057148 ∧
    Nat.card (shortCurve ((-95051 : F) * 2 ^ 2)
      ((11279326 : F) * 2 ^ 3)).Point =
        233970423115425145549737651362517029924 := by
  exact ⟨
    Cryptopals.ConcreteChallenge60OrderElementary.base_order_unconditional,
    Cryptopals.ConcreteCurve210Elementary.b210_order_unconditional,
    Cryptopals.ConcreteCurve504Elementary.b504_order_unconditional,
    Cryptopals.ConcreteCurve727Elementary.b727_order_unconditional,
    Cryptopals.ConcreteChallenge60OrderElementary.twist_order_unconditional
  ⟩

end Cryptopals.PublishedCurveOrdersCertified
