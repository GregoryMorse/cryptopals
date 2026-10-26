import SchoofDivisionWeightedProjection

set_option autoImplicit false

/-! Accepted entry cores derive their inverse, factor and seeds. No
successful initialization or per-cache operand certificate is an input. -/
namespace Cryptopals.SchoofDivisionWeightedEntryCore

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofMemoizedRecurrence SchoofMemoScheduleMeaning

noncomputable def tagged (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (a b : Int) (n : Nat) (cache : Cache SchoofDivisionMemo.Value) :
    SchoofWeightedMemo.Report SchoofDivisionMemo.Value (List Int) :=
  SchoofDivisionWeightedProjection.projectTagged
    (SchoofDivisionWeightedMemo.tagged csharp p a b (SchoofDivisionEvenFinishWork.half p large) (n+1) n cache)

def taggedBudget (height bits limit initial n : Nat) : Nat :=
  SchoofWeightedMemoBounds.budget false initial n bits
    (SchoofDivisionMemoAssemblyWork.taggedBudget height bits limit)+64

theorem tagged_bound (csharp : Bool) (p height bits limit : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (limitBits : limit.size ≤ bits)
    (a b : Int) (ha : Cell p a) (hb : Cell p b) (n : Nat) (selected : n ≤ limit)
    (positive : 0 < n) (odd : n%2=1) (cache : Cache SchoofDivisionMemo.Value)
    (invariant : SchoofMemoCacheQuery.Invariant
      (SchoofDivisionMemo.spec p a b (SchoofDivisionEvenFinishWork.half p large)
        (SchoofDivisionEvenFinishWork.half_law p large)) bits cache) :
    (tagged csharp p large a b n cache).result=
      some (SchoofDivisionMemo.spec p a b (SchoofDivisionEvenFinishWork.half p large)
        (SchoofDivisionEvenFinishWork.half_law p large) n).coefficient ∧
    SchoofMemoCacheQuery.Invariant
      (SchoofDivisionMemo.spec p a b (SchoofDivisionEvenFinishWork.half p large)
        (SchoofDivisionEvenFinishWork.half_law p large)) bits (tagged csharp p large a b n cache).cache ∧
    SchoofWeightedMemoBounds.total (tagged csharp p large a b n cache) ≤
      taggedBudget height bits limit (keys cache).card n := by
  have value := SchoofDivisionWeightedMemo.tagged_bound csharp p height bits limit large within limitBits
    a b _ ha hb (SchoofDivisionEvenFinishWork.half_canonical p large)
    (SchoofDivisionEvenFinishWork.half_law p large) n selected cache invariant
  have projection := SchoofDivisionWeightedProjection.tagged_projection
    (SchoofDivisionWeightedMemo.tagged csharp p a b (SchoofDivisionEvenFinishWork.half p large) (n+1) n cache)
    _ value.1
    (SchoofDivisionWeightedProjection.tagged_spec_no_y p a b _ (SchoofDivisionEvenFinishWork.half_law p large) n positive odd)
  refine ⟨projection.1,?_,?_⟩
  · exact value.2.1
  · unfold tagged
    rw [projection.2.2]
    exact Nat.add_le_add_right value.2.2 64

noncomputable def free (csharp : Bool) (p : Nat) (a b : Int) (n : Nat) :
    SchoofWeightedMemo.Report (List Int) (List Int) :=
  let factor := SchoofDivisionBaseWork.fourth p a b
  let actual := SchoofDivisionWeightedMemo.free csharp p a b factor (n+1) n (SchoofDivisionFreeMemo.seeds p a b)
  let final := SchoofDivisionWeightedProjection.normalizeResult p actual
  ⟨final.result,final.cache,final.arithmetic+SchoofDivisionBaseWork.preparationCost csharp p a b,final.cacheWork⟩

def freeBudget (csharp : Bool) (height n : Nat) : Nat :=
  SchoofWeightedMemoBounds.budget (!csharp) 5 n (SchoofDivisionWeightedMemo.keyBits n)
    (SchoofDivisionMemoAssemblyWork.freeBudget height (SchoofDivisionWeightedMemo.keyBits n) n)+
    SchoofDivisionPrimitiveWork.normalizeBudget height height (SchoofDivisionMemoAssemblyWork.width n)+
    SchoofDivisionBaseWork.preparationBudget height

theorem free_total (csharp : Bool) (p : Nat) (a b : Int) (n : Nat) :
    SchoofWeightedMemoBounds.total (free csharp p a b n)=
      SchoofWeightedMemoBounds.total (SchoofDivisionWeightedProjection.normalizeResult p
        (SchoofDivisionWeightedMemo.free csharp p a b (SchoofDivisionBaseWork.fourth p a b)
          (n+1) n (SchoofDivisionFreeMemo.seeds p a b)))+
        SchoofDivisionBaseWork.preparationCost csharp p a b := by
  unfold free SchoofWeightedMemoBounds.total
  dsimp only
  omega

theorem free_bound (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (within : p < 2^height) (a b : Int) (ha : Cell p a) (hb : Cell p b) (n : Nat) :
    (free csharp p a b n).result=some (SchoofDivisionFreeMemo.spec p a b n) ∧
    SchoofMemoCacheQuery.Invariant (SchoofDivisionFreeMemo.spec p a b)
      (SchoofDivisionWeightedMemo.keyBits n) (free csharp p a b n).cache ∧
    SchoofWeightedMemoBounds.total (free csharp p a b n) ≤ freeBudget csharp height n := by
  have factor := SchoofDivisionWeightedMemo.prepared_factor p height within a b ha hb
  have seeds := SchoofDivisionWeightedMemo.seeds_invariant p (SchoofDivisionWeightedMemo.keyBits n)
    a b (SchoofDivisionWeightedMemo.key_bits_three n)
  have value := SchoofDivisionWeightedMemo.free_bound csharp p height (SchoofDivisionWeightedMemo.keyBits n) n
    large within (SchoofDivisionWeightedMemo.limit_bits n) a b ha hb _ factor.1 factor.2 n (Nat.le_refl n) _ seeds
  have projection := SchoofDivisionWeightedProjection.normalization_projection p
    (SchoofDivisionWeightedMemo.free csharp p a b (SchoofDivisionBaseWork.fourth p a b)
      (n+1) n (SchoofDivisionFreeMemo.seeds p a b)) _ value.1
  have canonical := SchoofDivisionWeightedProjection.free_spec_canonical p large a b n
  have coefficients := SchoofDivisionMemoBounds.free_selected_index_bound p height large within a b (max n 4) n (Nat.le_max_left n 4)
  have normalization := SchoofDivisionPrimitiveWork.normalize_cost_bound p height height
    (SchoofDivisionMemoAssemblyWork.width n) within _ coefficients
  have aBits := Nat.size_le.mpr ((cell_nat_abs p a ha).trans within)
  have bBits := Nat.size_le.mpr ((cell_nat_abs p b hb).trans within)
  have preparation := SchoofDivisionBaseWork.preparation_cost_bound csharp p height large within a b aBits bBits
  have work := value.2.2
  rw [SchoofDivisionFreeMemo.seeds_keys,Finset.card_range] at work
  refine ⟨?_,value.2.1,?_⟩
  · change (SchoofDivisionWeightedProjection.normalizeResult p
      (SchoofDivisionWeightedMemo.free csharp p a b (SchoofDivisionBaseWork.fourth p a b)
        (n+1) n (SchoofDivisionFreeMemo.seeds p a b))).result=some _
    rw [projection.1,canonical]
  · rw [free_total]
    rw [projection.2.2]
    exact Nat.add_le_add (Nat.add_le_add work normalization) preparation

end Cryptopals.SchoofDivisionWeightedEntryCore
