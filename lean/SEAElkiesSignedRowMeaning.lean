import SEAElkiesSignedRowWork
import SchoofPointHostWork

set_option autoImplicit false

/-! Returned source flags describe both projective comparisons in every
compatible field extension. Point finiteness and prime-order uniqueness
are not assumptions of the row's cost or comparison statements. -/
namespace Cryptopals.SEAElkiesSignedRowMeaning

open SchoofIntBridge SchoofFixedCanonicalArrays SchoofPointRuntime SchoofPointScheduleBounds
open SchoofPairPowerMeaning

abbrev Point := SEAElkiesSignedOppositeWork.Point

variable {p height width : Nat} [Fact (Nat.Prime p)]
variable {K : Type*} [Field K] [DecidableEq K]

noncomputable def atPoint (hom : ZMod p →+* K) (x y : K) (point : Point) : SchoofProjective.Point K :=
  SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) point

def opposite (point : SchoofProjective.Point K) : SchoofProjective.Point K := ⟨point.x,-point.y,point.z⟩

theorem ordered_output (plus minus : Bool) (ell scalar : Nat) (history : List Nat) :
    SEAElkiesSignedMatchesWork.append minus (ell-scalar) (SEAElkiesSignedMatchesWork.append plus scalar history)=
      history++(if plus then [scalar] else [])++(if minus then [ell-scalar] else []) := by
  cases plus <;> cases minus <;> simp [SEAElkiesSignedMatchesWork.append,List.append_assoc]

theorem reference_flags (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (ell scalar : Nat) (low : List Int) (leading : Int) (frobenius current : Point) (history result : List Nat)
    (returned : SEAElkiesSignedRowWork.reference ctx ell scalar low leading frobenius current history=.ok (some result)) :
    ∃ plus minus : Bool,
      SEAElkiesKernelPointWork.manual ctx low leading current=([],[]) ∧
      (SchoofProjective.samePoint (atPoint hom x y frobenius) (atPoint hom x y current) ↔ plus=true) ∧
      (SchoofProjective.samePoint (atPoint hom x y frobenius) (opposite (atPoint hom x y current)) ↔ minus=true) ∧
      result=history++(if plus then [scalar] else [])++(if minus then [ell-scalar] else []) := by
  have selected := (SEAElkiesSignedRowWork.returned_some_iff ctx ell scalar low leading frobenius current history result).mp returned
  obtain ⟨plus,minus,hp,hn,output⟩ :=
    (SEAElkiesSignedComparisonsWork.returned_iff ctx ell scalar frobenius current history result).mp selected.2
  have positive := SchoofPointHostWork.same_reference_field ctx hom x y root curve frobenius current plus hp
  have negative := SchoofPointHostWork.same_reference_field ctx hom x y root curve frobenius
    (SEAElkiesSignedOppositeWork.reference p current) minus hn
  have mappedOpposite : atPoint hom x y (SEAElkiesSignedOppositeWork.reference p current)=opposite (atPoint hom x y current) :=
    SEAElkiesSignedOppositeWork.reference_at hom x y current
  change SchoofProjective.samePoint (atPoint hom x y frobenius)
    (atPoint hom x y (SEAElkiesSignedOppositeWork.reference p current)) ↔ minus=true at negative
  rw [mappedOpposite] at negative
  exact ⟨plus,minus,selected.1,positive,negative,output.trans (ordered_output plus minus ell scalar history)⟩

theorem actual_flags (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (ell scalar : Nat) (positive : 0 < scalar) (half : 2*scalar < ell) (low : List Int) (leading : Int)
    (frobenius current : Point) (hf : GoodPoint p height width frobenius) (hc : GoodPoint p height width current)
    (history result : List Nat) (range : ∀ value ∈ history, 0 < value ∧ value < ell)
    (state : Runtime) (valid : Valid ctx state)
    (returned : (SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).result=.ok (some result)) :
    ∃ plus minus : Bool,
      SEAElkiesKernelPointWork.manual ctx low leading current=([],[]) ∧
      (SchoofProjective.samePoint (atPoint hom x y frobenius) (atPoint hom x y current) ↔ plus=true) ∧
      (SchoofProjective.samePoint (atPoint hom x y frobenius) (opposite (atPoint hom x y current)) ↔ minus=true) ∧
      result=history++(if plus then [scalar] else [])++(if minus then [ell-scalar] else []) := by
  have erased := (SEAElkiesSignedRowWork.complete_checked ctx ell scalar positive half low leading
    frobenius current hf hc history range state valid).1
  exact reference_flags ctx hom x y root curve ell scalar low leading frobenius current history result (erased.symm.trans returned)

omit [DecidableEq K] in
theorem actual_root (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (ell scalar : Nat) (positive : 0 < scalar) (half : 2*scalar < ell) (low : List Int) (leading : Int)
    (frobenius current : Point) (hf : GoodPoint p height width frobenius) (hc : GoodPoint p height width current)
    (history result : List Nat) (range : ∀ value ∈ history, 0 < value ∧ value < ell)
    (state : Runtime) (valid : Valid ctx state)
    (returned : (SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).result=.ok (some result))
    (u : K) (coordinate : evaluatePair p hom x y current.x=u*(evaluatePair p hom x y current.z)^2)
    (nonzero : evaluatePair p hom x y current.z≠0) : (denote p (low++[leading])).eval₂ hom u=0 := by
  have erased := (SEAElkiesSignedRowWork.complete_checked ctx ell scalar positive half low leading
    frobenius current hf hc history range state valid).1
  have selected := (SEAElkiesSignedRowWork.returned_some_iff ctx ell scalar low leading
    frobenius current history result).mp (erased.symm.trans returned)
  have literal := (SEAElkiesKernelPointWork.erases ctx low leading current state.arithmetic valid.2.1).trans selected.1
  exact SEAElkiesKernelPointMeaning.literal_zero_implies_root ctx hom x y root curve low leading current u
    coordinate nonzero state.arithmetic valid.2.1 literal

theorem actual_split (ctx : Context p height width) (ell scalar : Nat)
    (positive : 0 < scalar) (half : 2*scalar < ell) (low : List Int) (leading : Int)
    (frobenius current : Point) (hf : GoodPoint p height width frobenius) (hc : GoodPoint p height width current)
    (history : List Nat) (range : ∀ value ∈ history, 0 < value ∧ value < ell)
    (state : Runtime) (valid : Valid ctx state) (value : SchoofPairProductWork.Value)
    (failed : (SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).result=.error value) :
    uncached ctx value=none := by
  have erased := (SEAElkiesSignedRowWork.complete_checked ctx ell scalar positive half low leading
    frobenius current hf hc history range state valid).1
  exact SEAElkiesSignedRowWork.reference_error ctx ell scalar low leading frobenius current history value (erased.symm.trans failed)

theorem actual_length (ctx : Context p height width) (ell scalar : Nat)
    (positive : 0 < scalar) (half : 2*scalar < ell) (low : List Int) (leading : Int)
    (frobenius current : Point) (hf : GoodPoint p height width frobenius) (hc : GoodPoint p height width current)
    (history result : List Nat) (range : ∀ value ∈ history, 0 < value ∧ value < ell)
    (state : Runtime) (valid : Valid ctx state)
    (returned : (SEAElkiesSignedRowWork.execute ctx ell scalar low leading frobenius current history state).result=.ok (some result)) :
    ∃ plus minus : Bool, result.length=history.length+(if plus then 1 else 0)+(if minus then 1 else 0) := by
  have erased := (SEAElkiesSignedRowWork.complete_checked ctx ell scalar positive half low leading
    frobenius current hf hc history range state valid).1
  have selected := (SEAElkiesSignedRowWork.returned_some_iff ctx ell scalar low leading
    frobenius current history result).mp (erased.symm.trans returned)
  exact SEAElkiesSignedComparisonsWork.returned_length ctx ell scalar frobenius current history result selected.2

end Cryptopals.SEAElkiesSignedRowMeaning
