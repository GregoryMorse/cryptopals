import SchoofPointRuntime
import Mathlib.Data.Finset.Lattice.Fold

set_option autoImplicit false

/-! A finite maximum over all possible degree/host budget shapes at the
fixed global input width. Templates price operations; they are not fed to
the curve algorithm. In particular no squarefree template is assumed.
No degree monotonicity is needed, and taking a maximum introduces no
extra width factor into a later polynomial upper bound. -/
namespace Cryptopals.SchoofFiniteBudgetCap

open SchoofPointRuntime SchoofCanonicalCoefficients

variable {p height width : Nat} [Fact (Nat.Prime p)]

def pricingDegree (width degree : Nat) : Nat := max 1 (min degree width)

theorem pricing_positive (width degree : Nat) : 0<pricingDegree width degree := by unfold pricingDegree; omega

theorem pricing_bounded (width degree : Nat) (room : 1≤width) : pricingDegree width degree≤width := by unfold pricingDegree; omega

theorem pricing_exact (width degree : Nat) (positive : 0<degree) (bounded : degree≤width) : pricingDegree width degree=degree := by
  unfold pricingDegree
  omega

def template (origin : Context p height width) (host : Bool) (degree : Nat) : Context p height width where
  csharp := host
  initial := List.replicate (pricingDegree width degree) 0
  cubic := origin.cubic
  initialValid := by
    intro value member
    have same := (List.mem_replicate.mp member).2
    subst value
    exact ⟨by omega,by have := (Fact.out : Nat.Prime p).pos; exact_mod_cast this⟩
  positive := by simp only [List.length_replicate]; exact pricing_positive width degree
  degreeBound := by
    simp only [List.length_replicate]
    exact pricing_bounded width degree (by have := origin.positive; have := origin.degreeBound; omega)
  within := origin.within
  cubicBound := origin.cubicBound

theorem template_length (origin : Context p height width) (host : Bool) (degree : Nat) :
    (template origin host degree).initial.length=pricingDegree width degree := List.length_replicate

theorem template_matches (origin actual : Context p height width) :
    (template origin actual.csharp actual.initial.length).initial.length=actual.initial.length := by
  rw [template_length,pricing_exact width actual.initial.length actual.positive actual.degreeBound]

def cap (origin : Context p height width) (price : Context p height width → Nat) : Nat :=
  (Finset.range (width+1)).sup (fun degree => max (price (template origin false degree)) (price (template origin true degree)))

theorem member_bound (origin : Context p height width) (price : Context p height width → Nat)
    (host : Bool) (degree : Nat) (bounded : degree≤width) : price (template origin host degree)≤cap origin price := by
  have member : degree∈Finset.range (width+1) := Finset.mem_range.mpr (by omega)
  have top := Finset.le_sup (f := fun degree => max (price (template origin false degree)) (price (template origin true degree))) member
  cases host
  · exact (Nat.le_max_left _ _).trans top
  · exact (Nat.le_max_right _ _).trans top

theorem context_bound (origin : Context p height width) (price : Context p height width → Nat)
    (shape : ∀ first second : Context p height width, first.initial.length=second.initial.length → first.csharp=second.csharp → price first=price second)
    (actual : Context p height width) : price actual≤cap origin price := by
  have same := shape actual (template origin actual.csharp actual.initial.length) (template_matches origin actual).symm rfl
  rw [same]
  exact member_bound origin price actual.csharp actual.initial.length actual.degreeBound

theorem cap_le (origin : Context p height width) (price : Context p height width → Nat) (bound : Nat)
    (bounded : ∀ host degree, degree≤width → price (template origin host degree)≤bound) : cap origin price≤bound := by
  apply Finset.sup_le
  intro degree member
  have within : degree≤width := by have := Finset.mem_range.mp member; omega
  exact max_le (bounded false degree within) (bounded true degree within)

end Cryptopals.SchoofFiniteBudgetCap
