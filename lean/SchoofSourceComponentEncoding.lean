import SchoofSourceArrayEncoding

/-! Rebuilding a host component reduces its stored y sign again. This
changes its polynomial representative but preserves every compatible
geometric point, component validity and the exact retry rank/weight. -/
namespace Cryptopals.SchoofSourceComponentEncoding

open Polynomial
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofSplitComplexity
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofIntegerSplitInvariant
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofPreparedHost
open Cryptopals.SchoofPreparedTraceFailure
open Cryptopals.SchoofSourceArrayEncoding

def rawRoot (p : Nat) [Fact (Nat.Prime p)] (state : RuntimeComponent (ZMod p)) : Option (List Int) :=
  state.yRoot.map (fun root => coefficients p root (root.natDegree + 1))

noncomputable def encoded (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (state : RuntimeComponent (ZMod p)) : RuntimeComponent (ZMod p) :=
  component backend p (initial p state.modulus) (rawRoot p state)

theorem encoded_modulus (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (state : RuntimeComponent (ZMod p)) (monic : state.modulus.Monic) :
    (encoded backend p state).modulus = state.modulus := monic_parent_meaning p state.modulus monic

theorem encoded_root (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (state : RuntimeComponent (ZMod p)) (monic : state.modulus.Monic) :
    (encoded backend p state).yRoot = state.yRoot.map (fun root => root %ₘ state.modulus) := by
  cases selected : state.yRoot with
  | none => simp [encoded, component, normalizedRoot, rawRoot, selected]
  | some root =>
    simp only [encoded, component, normalizedRoot, rawRoot, selected, Option.map_some]
    rw [reducer_polynomial, coefficients_meaning, monic_parent_meaning p state.modulus monic]

theorem encoded_rank (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (state : RuntimeComponent (ZMod p)) (monic : state.modulus.Monic) :
    (encoded backend p state).rank = state.rank := by
  simp only [RuntimeComponent.rank, RuntimeComponent.shape, rank,
    encoded_modulus backend p state monic, encoded_root backend p state monic, Option.isNone_map]
  rfl

theorem encoded_weight (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (state : RuntimeComponent (ZMod p)) (monic : state.modulus.Monic) :
    weight (encoded backend p state) = weight state := by
  simp only [weight, encoded_modulus backend p state monic, encoded_root backend p state monic,
    Option.isNone_map]

theorem encoded_compatible (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (state : RuntimeComponent (ZMod p)) (monic : state.modulus.Monic)
    {K : Type*} [Field K] (hom : ZMod p →+* K) (f : Polynomial (ZMod p)) (x y : K) :
    (encoded backend p state).compatibleOver hom f x y ↔ state.compatibleOver hom f x y := by
  simp only [RuntimeComponent.compatibleOver, encoded_modulus backend p state monic,
    encoded_root backend p state monic]
  cases selected : state.yRoot with
  | none => rfl
  | some root =>
    simp only [Option.map_some]
    constructor <;> intro point
    · refine ⟨point.1, point.2.1, ?_⟩
      rw [Cryptopals.SchoofComponentSplit.eval₂_remainder_at_root hom _ _ x point.1] at point
      exact point.2.2
    · refine ⟨point.1, point.2.1, ?_⟩
      rw [Cryptopals.SchoofComponentSplit.eval₂_remainder_at_root hom _ _ x point.1]
      exact point.2.2

theorem encoded_valid (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (original f : Polynomial (ZMod p)) (state : RuntimeComponent (ZMod p))
    (valid : Valid original f state) : Valid original f (encoded backend p state) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [encoded_modulus backend p state valid.monic]; exact valid.monic
  · rw [encoded_modulus backend p state valid.monic]; exact valid.positive
  · rw [encoded_modulus backend p state valid.monic]; exact valid.divides
  · intro root selected
    rw [encoded_modulus backend p state valid.monic]
    rw [encoded_root backend p state valid.monic] at selected
    obtain ⟨sourceRoot, sourceSelected, rfl⟩ := Option.map_eq_some_iff.mp selected
    have difference : state.modulus ∣ (sourceRoot %ₘ state.modulus) ^ 2 - sourceRoot ^ 2 := by
      refine ⟨(state.modulus * (sourceRoot /ₘ state.modulus) - 2 * sourceRoot) *
        (sourceRoot /ₘ state.modulus), ?_⟩
      rw [Polynomial.modByMonic_eq_sub_mul_div]
      ring
    convert dvd_add difference (valid.sign sourceRoot sourceSelected) using 1; ring

def restoreSplit (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (f : Polynomial (ZMod p)) (state : RuntimeComponent (ZMod p)) (monic : state.modulus.Monic)
    (children : RuntimeSplit f (encoded backend p state)) : RuntimeSplit f state where
  left := children.left
  right := children.right
  leftDivides := by
    simpa only [encoded_modulus backend p state monic] using children.leftDivides
  rightDivides := by
    simpa only [encoded_modulus backend p state monic] using children.rightDivides
  leftSmaller := children.leftSmaller.trans_eq (encoded_rank backend p state monic)
  rightSmaller := children.rightSmaller.trans_eq (encoded_rank backend p state monic)
  coversOver := by
    intro K _ hom x y compatible
    exact children.coversOver hom x y ((encoded_compatible backend p state monic hom f x y).mpr compatible)

theorem restoreSplit_preserved (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    (original f : Polynomial (ZMod p)) (state : RuntimeComponent (ZMod p)) (monic : state.modulus.Monic)
    (children : RuntimeSplit f (encoded backend p state)) (preserved : Preserved original f children) :
    Preserved original f (restoreSplit backend p f state monic children) := by
  exact ⟨preserved.1, preserved.2.1, preserved.2.2.trans (encoded_weight backend p state monic)⟩

end Cryptopals.SchoofSourceComponentEncoding
