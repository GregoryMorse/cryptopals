import SchoofFactorChildConstruction
import SchoofSplitComplexity

set_option autoImplicit false

/-! Eager Python initialization changes a signed root's polynomial
representative, whereas lazy C# initialization retains the raw array.
Both preserve the complete quotient-root law, geometric points, sign
kind and the degree/sign weight used in recursive work accounting. -/
namespace Cryptopals.SchoofPreparedRootTransport

open Polynomial SchoofFixedCanonicalArrays SchoofPointRuntime SchoofPreparedStartContracts
open SchoofConstructedFrobeniusWork SchoofSplitTermination
open SchoofIntBridge SchoofCanonicalCoefficients

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem stored_root (ctx : Context p height width) (a : Int) (root : Option (List Int)) :
    (initializeValues ctx a root).root=
      if ctx.csharp then root else root.map (SchoofCubicCacheWork.manual p ctx.initial) := by
  cases host : ctx.csharp
  · simpa only [initializeValues,SchoofPreparedInitializationWork.execute,host,Bool.false_eq_true,↓reduceIte] using
      SchoofPreparedInitializationWork.eager_root_manual p ctx.initial ctx.cubic ctx.initialValid a root
  · simp only [initializeValues,SchoofPreparedInitializationWork.execute,host,↓reduceIte]

theorem stored_none_iff (ctx : Context p height width) (a : Int) (root : Option (List Int)) :
    (initializeValues ctx a root).root=none ↔ root=none := by
  rw [stored_root]
  cases ctx.csharp <;> cases root <;> simp

theorem stored_kind (ctx : Context p height width) (a : Int) (root : Option (List Int)) :
    (initializeValues ctx a root).root.isNone=root.isNone := by
  rw [stored_root]
  cases ctx.csharp <;> cases root <;> rfl

theorem reduce_root_law (ctx : Context p height width) (raw : List Int)
    (law : RootLaw p ctx.initial ctx.cubic raw) :
    RootLaw p ctx.initial ctx.cubic (SchoofCubicCacheWork.manual p ctx.initial raw) := by
  have meaning := SchoofReductionDispatchWork.schoolbook_correct true p ctx.initial raw ctx.initialValid
  change denote p (SchoofCubicCacheWork.manual p ctx.initial raw)=denote p raw%ₘdenote p (ctx.initial++[1]) at meaning
  unfold RootLaw
  rw [meaning,pow_two,← Polynomial.mul_modByMonic,← pow_two]
  exact law

theorem stored_root_law (ctx : Context p height width) (a : Int) (root : Option (List Int))
    (laws : ∀ raw, root=some raw → RootLaw p ctx.initial ctx.cubic raw)
    (stored : List Int) (found : (initializeValues ctx a root).root=some stored) :
    RootLaw p ctx.initial ctx.cubic stored := by
  rw [stored_root] at found
  split at found
  · exact laws stored found
  · obtain ⟨raw,selected,rfl⟩ := Option.map_eq_some_iff.mp found
    exact reduce_root_law ctx raw (laws raw selected)

noncomputable def component (ctx : Context p height width) (root : Option (List Int)) : RuntimeComponent (ZMod p) :=
  ⟨denote p (ctx.initial++[1]),root.map (denote p)⟩

theorem modulus_degree (ctx : Context p height width) : (denote p (ctx.initial++[1])).natDegree=ctx.initial.length := by
  have normalized := normalized_modulus_isMonicOfDegree p ctx.initial 1 1 (by simp)
  have equal : normalizeIntegerCoefficients p (ctx.initial++[1]) 1=ctx.initial++[1] := by
    have all := SchoofFastReducerWork.modulus_canonical p (Fact.out : Nat.Prime p).one_lt ctx.initial ctx.initialValid
    change (ctx.initial++[1]).map (fun cell => (cell*1)%(p:Int))=ctx.initial++[1]
    calc
      _ = (ctx.initial++[1]).map id := List.map_congr_left (by intro cell member; simpa only [Int.mul_one,id_eq] using cell_reduced p cell (all cell member))
      _ = _ := List.map_id _
  simpa only [equal,denote] using normalized.natDegree_eq

theorem component_valid (ctx : Context p height width) (original : Polynomial (ZMod p))
    (divides : denote p (ctx.initial++[1])∣original) (root : Option (List Int))
    (laws : ∀ raw, root=some raw → RootLaw p ctx.initial ctx.cubic raw) :
    SchoofComponentInvariant.Valid original (denote p ctx.cubic) (component ctx root) := by
  refine ⟨SchoofNormQuotientModel.modulus_monic ctx,?_,divides,?_⟩
  · change 0<(denote p (ctx.initial++[1])).natDegree
    rw [modulus_degree]
    exact ctx.positive
  · intro stored selected
    obtain ⟨raw,found,rfl⟩ := Option.map_eq_some_iff.mp selected
    apply (modByMonic_eq_zero_iff_dvd (SchoofNormQuotientModel.modulus_monic ctx)).mp
    rw [sub_modByMonic,laws raw found,sub_self]

theorem prepared_valid (ctx : Context p height width) (original : Polynomial (ZMod p))
    (divides : denote p (ctx.initial++[1])∣original) (a : Int) (root : Option (List Int))
    (laws : ∀ raw, root=some raw → RootLaw p ctx.initial ctx.cubic raw) :
    SchoofComponentInvariant.Valid original (denote p ctx.cubic) (component ctx (initializeValues ctx a root).root) :=
  component_valid ctx original divides _ (stored_root_law ctx a root laws)

theorem component_weight (ctx : Context p height width) (root : Option (List Int)) :
    SchoofSplitComplexity.weight (component ctx root)=ctx.initial.length*(if root.isNone then 2 else 1) := by
  simp only [SchoofSplitComplexity.weight,component,modulus_degree,Option.isNone_map]

theorem prepared_weight (ctx : Context p height width) (a : Int) (root : Option (List Int)) :
    SchoofSplitComplexity.weight (component ctx (initializeValues ctx a root).root)=
      SchoofSplitComplexity.weight (component ctx root) := by
  rw [component_weight,component_weight,stored_kind]

theorem weight_positive (ctx : Context p height width) (root : Option (List Int)) :
    0<SchoofSplitComplexity.weight (component ctx root) := by
  rw [component_weight]
  have positive := ctx.positive
  cases root <;> simp only [Option.isNone_none,Option.isNone_some,Bool.false_eq_true,↓reduceIte,Nat.mul_one] <;> omega

theorem prepared_compatible (ctx : Context p height width) (a : Int) (root : Option (List Int))
    {K : Type*} [Field K] (hom : ZMod p →+* K) (x y : K) :
    (component ctx (initializeValues ctx a root).root).compatibleOver hom (denote p ctx.cubic) x y ↔
      (component ctx root).compatibleOver hom (denote p ctx.cubic) x y := by
  rw [stored_root]
  split
  · rfl
  · cases root with
    | none => rfl
    | some raw =>
        simp only [component,RuntimeComponent.compatibleOver,Option.map_some]
        have meaning := SchoofReductionDispatchWork.schoolbook_correct true p ctx.initial raw ctx.initialValid
        change denote p (SchoofCubicCacheWork.manual p ctx.initial raw)=denote p raw%ₘdenote p (ctx.initial++[1]) at meaning
        rw [meaning]
        constructor <;> intro point
        · refine ⟨point.1,point.2.1,?_⟩
          rw [SchoofComponentSplit.eval₂_remainder_at_root hom _ _ x point.1] at point
          exact point.2.2
        · refine ⟨point.1,point.2.1,?_⟩
          rw [SchoofComponentSplit.eval₂_remainder_at_root hom _ _ x point.1]
          exact point.2.2

end Cryptopals.SchoofPreparedRootTransport
