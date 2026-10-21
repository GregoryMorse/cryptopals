import SchoofAutomaticSource
import PublishedCurveOrdersCertified

/-! The automatic source counter on all four published challenge curves.
Known cardinalities occur only in result theorems. The counting program
receives the field and curve coefficients, never the proposed order. -/
namespace Cryptopals.SchoofPublishedSource

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofPreparedHost

abbrev field : Nat := 233970423115425145524320034830162017933

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa only [field] using PrattField.published_field_prime_literal⟩

private instance : (shortCurve ((-95051 : Int) : ZMod field) ((11279326 : Int) : ZMod field)).IsElliptic :=
  ConcreteCurve.base_elliptic
private instance : (shortCurve ((-95051 : Int) : ZMod field) ((210 : Int) : ZMod field)).IsElliptic :=
  ConcreteCurve.b210_elliptic
private instance : (shortCurve ((-95051 : Int) : ZMod field) ((504 : Int) : ZMod field)).IsElliptic :=
  ConcreteCurve.b504_elliptic
private instance : (shortCurve ((-95051 : Int) : ZMod field) ((727 : Int) : ZMod field)).IsElliptic :=
  ConcreteCurve.b727_elliptic

noncomputable def publishedCount (backend : Backend) (b : Int)
    [(shortCurve ((-95051 : Int) : ZMod field) (b : ZMod field)).IsElliptic] : Option Int :=
  SchoofAutomaticSource.countCanonical backend field (-95051) b (by decide)

private theorem count_of_cardinality (backend : Backend) (b : Int)
    [(shortCurve ((-95051 : Int) : ZMod field) (b : ZMod field)).IsElliptic]
    (order : Nat) (known : Nat.card (ConcreteCurve.curve (b : ConcreteCurve.F)).Point = order) :
    publishedCount backend b = some (order : Int) := by
  have actual : Nat.card (shortCurve ((-95051 : Int) : ZMod field) (b : ZMod field)).Point = order := by
    change Nat.card (ConcreteCurve.curve (b : ConcreteCurve.F)).Point = order
    exact known
  change SchoofAutomaticSource.countCanonical backend field (-95051) b (by decide) = some (order : Int)
  exact (SchoofAutomaticSource.canonical_count_correct backend field (-95051) b (by decide)).trans
    (congrArg (fun value : Nat => some (value : Int)) actual)

theorem base_count (backend : Backend) :
    publishedCount backend 11279326 =
      some 233970423115425145498902418297807005944 := by
  exact count_of_cardinality backend 11279326 _ PublishedCurveOrdersCertified.all_published_orders.1

theorem b210_count (backend : Backend) :
    publishedCount backend 210 =
      some 233970423115425145550826547352470124412 := by
  exact count_of_cardinality backend 210 _ PublishedCurveOrdersCertified.all_published_orders.2.1

theorem b504_count (backend : Backend) :
    publishedCount backend 504 =
      some 233970423115425145544350131142039591210 := by
  exact count_of_cardinality backend 504 _ PublishedCurveOrdersCertified.all_published_orders.2.2.1

theorem b727_count (backend : Backend) :
    publishedCount backend 727 =
      some 233970423115425145545378039958152057148 := by
  exact count_of_cardinality backend 727 _ PublishedCurveOrdersCertified.all_published_orders.2.2.2.1

end Cryptopals.SchoofPublishedSource
