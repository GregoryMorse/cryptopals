import PolynomialEdfPublicLeavesBridge63
import PolynomialEdfPublicFactorEntry63
import PolynomialEdfPublicFactorWords63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialEdfPublicFactorLeaves63

open GF128WordPolynomial GF128WordDivision GF128WordSquareFree
open GF128WordFrobenius GF128WordEDF GF128WordFactorization GF128WordFullFactorization
open SquareFreeSource63 PolynomialEdfPublicLeavesBridge63

/-- Complete leaves and multiplicities from the certified cached-DDF
    source buckets of each checked square-free layer. -/
noncomputable def cachedLayerLeaves :
    (entries : List SquareFreeSource63.Entry) →
    (∀ entry ∈ entries, Good entry) → List (EDFBucket × Nat)
  | [], _ => []
  | entry :: rest, good =>
      let state := PolynomialDdfDegreeBudget63.stateFor entry
        (good entry List.mem_cons_self)
      (edfLeaves (PolynomialEDFCheckedBucketLift63.liftEntries
        (DdfCachedLoop63.factorDegrees state)
        (DdfCachedLoop63.total_classified state))).map
          (fun leaf => (leaf, entry.2)) ++
        cachedLayerLeaves rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem certified_layers_run_eq_cached (entries : List SquareFreeSource63.Entry)
    (valid : ValidLayers entries)
    (squarefree : ∀ entry ∈ entries, Squarefree (denote entry.1))
    (good : ∀ entry ∈ entries, Good entry) :
    certifiedLayersRun entries valid squarefree = cachedLayerLeaves entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have nonempty : trimWords entry.1 ≠ [] :=
        trimWords_nonempty_of_denote_nonzero entry.1 first.1.ne_zero
      have length := canonical_length_eq_degree_add_one entry.1 nonempty
      rw [denote_trimWords, first.2.1] at length
      have fuel : (trimWords entry.1).length - 1 =
          (denote entry.1).natDegree := by
        rw [first.2.1]
        omega
      let state := PolynomialDdfDegreeBudget63.stateFor entry first
      have head := ddf_edf_run_eq_cached_leaves state
      change ddfEdfRun (denote entry.1).natDegree state.algebra =
        edfLeaves (PolynomialEDFCheckedBucketLift63.liftEntries
          (DdfCachedLoop63.factorDegrees state)
          (DdfCachedLoop63.total_classified state)) at head
      have tail := ih
        (by
          intro e member
          exact valid e (List.mem_cons_of_mem _ member))
        (by
          intro e member
          exact squarefree e (List.mem_cons_of_mem _ member)) later
      change (ddfEdfRun ((trimWords entry.1).length - 1)
          (ddfInitial entry.1 _ _ _)).map (fun leaf => (leaf, entry.2)) ++
            certifiedLayersRun rest _ _ =
        (edfLeaves (PolynomialEDFCheckedBucketLift63.liftEntries
          (DdfCachedLoop63.factorDegrees state)
          (DdfCachedLoop63.total_classified state))).map
            (fun leaf => (leaf, entry.2)) ++ cachedLayerLeaves rest later
      rw [fuel]
      change (ddfEdfRun (denote entry.1).natDegree state.algebra).map
          (fun leaf => (leaf, entry.2)) ++ certifiedLayersRun rest _ _ = _
      rw [head, tail]

private theorem cached_layer_leaves_congr (left right : List SquareFreeSource63.Entry)
    (same : left = right)
    (leftGood : ∀ entry ∈ left, Good entry)
    (rightGood : ∀ entry ∈ right, Good entry) :
    cachedLayerLeaves left leftGood = cachedLayerLeaves right rightGood := by
  cases same
  rfl

/-- The public monic factorizer has an exact cached-DDF/EDF alternate on
    the checked square-free root-trace layers. -/
theorem factor_monic_eq_cached_leaves (input : Input) :
    factorMonicWords input.value input.nonempty input.monic =
      cachedLayerLeaves (PolynomialDdfCheckedLayerBudget63.Layers input)
        (PolynomialDdfCheckedLayerBudget63.traced_good input) := by
  let certified := certifiedSquareFreeLayers input.value input.nonempty input.monic
  let quality := squareFreeCheckedCertified_sound input.value input.nonempty input.monic
    certified.1 certified.2
  have layers := PolynomialEdfPublicFactorEntry63.certified_layers_eq_checked input
  have good : ∀ entry ∈ certified.1, Good entry := by
    rw [layers]
    exact PolynomialDdfCheckedLayerBudget63.traced_good input
  have work := certified_layers_run_eq_cached certified.1 quality.2.1
    quality.2.2 good
  have same := cached_layer_leaves_congr certified.1
    (PolynomialDdfCheckedLayerBudget63.Layers input) layers good
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
  exact work.trans same

/-- The executable arbitrary-input factorizer has the same complete leaves
    and multiplicities as the cached-DDF route after monic normalization. -/
theorem factor_words_eq_cached_leaves (value : List SquareFreeSource63.Word)
    (nonempty : trimWords value ≠ []) :
    factorWords value nonempty =
      cachedLayerLeaves
        (PolynomialDdfCheckedLayerBudget63.Layers
          (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty))
        (PolynomialDdfCheckedLayerBudget63.traced_good
          (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)) := by
  rw [PolynomialEdfPublicFactorWords63.factor_words_uses_normalized_input]
  exact factor_monic_eq_cached_leaves
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)

end Cryptopals.PolynomialEdfPublicFactorLeaves63
